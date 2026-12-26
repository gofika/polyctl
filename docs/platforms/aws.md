# AWS

Commands of the `polyctl aws` tree: Route 53, Route 53 Domains, EC2 (instances, key pairs, security groups, EBS volumes and snapshots), Elastic Load Balancing v2, Certificate Manager, RDS and CloudFront.

- [Login and permissions](#login-and-permissions)
- [Common behavior](#common-behavior)
- [Accounts](#accounts)
- [Command overview](#command-overview)
- [Route 53 and Route 53 Domains](#route-53-and-route-53-domains)
- [EC2 instances](#ec2-instances)
- [Instance sizes](#instance-sizes)
- [EC2 key pairs](#ec2-key-pairs)
- [EC2 security groups](#ec2-security-groups)
- [EBS volumes and snapshots](#ebs-volumes-and-snapshots)
- [Elastic Load Balancing v2](#elastic-load-balancing-v2)
- [Certificate Manager (ACM)](#certificate-manager-acm)
- [RDS database instances](#rds-database-instances)
- [CloudFront](#cloudfront)

## Login and permissions

Log in with `polyctl auth login aws` by signing in to the AWS console in the browser, as `aws login` does (`--set method=console`), with access keys (`keys`) or with a profile of `~/.aws/config` (`profile`). The recommended way is `polyctl auth login aws --create-key`: one console sign-in, after which polyctl creates an IAM access key and logs in with it.

| | `--set method=console` | `--create-key` (recommended) |
| --- | --- | --- |
| Lasts | the sign-in session: 12 hours by default (the AWS sign-in duration setting, see the [FAQ](../faq.md)) | until the key is deleted: it does not expire |
| Browser sign-in | at every login | once |
| Scripts and cron | until the session ends | yes |
| Created in the account | nothing | an IAM access key; an IAM user `polyctl-login-<user>@<hostname>` only when the console identity is a role or the root user |
| `auth logout` | removes the login | also deletes the key, after a confirmation (`--yes` in scripts); the IAM user stays |
| Rights | those of the console identity | the same policies; for a role or the root user, conditions that name the role (`aws:PrincipalArn` in resource policies), need MFA (`aws:MultiFactorAuthPresent`) or read session tags (`aws:PrincipalTag`) do not match the IAM user |

On a terminal the login asks which, `--create-key` preselected at a first login and the way of the account at a re-login; see [Login flows per platform](../accounts.md#aws). The IAM Identity Center login (`sso`) of earlier releases is gone: log in again with one of these. `--set region=` sets the default region of regional services; Route 53 and Route 53 Domains are global.

A denied call exits with code 3 and names the IAM action it needed (for example `ec2:RunInstances`, `elasticloadbalancing:CreateLoadBalancer`, `acm:RequestCertificate`, `rds:CreateDBInstance`). Permissions worth knowing in advance:

| Permission | Used by |
| --- | --- |
| `sts:GetCallerIdentity` | `aws whoami`; the `ACCOUNT` of `polyctl domain list`, read once when hosted zones or registered domains are synced (a failure leaves it `-` and fails nothing) |
| `ssm:GetParameter`, `ssm:GetParametersByPath` | picking the default Amazon Linux / Windows image of `ec2 instance create` (without them polyctl falls back to searching the Amazon images) |
| `iam:CreateServiceLinkedRole` | creating the first load balancer of an account |
| `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:CreateAccessKey`, `iam:DeleteAccessKey`; for a role or the root user also `iam:GetUser`, `iam:CreateUser`, `iam:TagUser`, `iam:AttachUserPolicy`, and to reuse the IAM user `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:DetachUserPolicy`, `iam:DeleteUserPolicy`, `iam:DeleteUserPermissionsBoundary`, and for a role `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:PutUserPolicy`, `iam:PutUserPermissionsBoundary` | `auth login aws --create-key`, with the console sign-in; `iam:DeleteAccessKey` of the key itself at `auth logout` |
| `ec2:DescribeSubnets`, `ec2:DescribeSecurityGroups`, `ec2:CreateSecurityGroup`, `ec2:CreateTags`, `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:ModifyInstanceAttribute` | opening the login port: `ec2 instance create` (unless `--access=false`) and `ec2 instance access` |
| `acm:RequestCertificate`, `acm:DescribeCertificate`, `acm:ListCertificates`, `acm:ImportCertificate` | the `acm certificate` commands |
| `acm:DeleteCertificate` | `acm certificate delete`, with `acm:DescribeCertificate` and `acm:ListCertificates`; `cert deploy --prune-expired` |
| `cloudfront:ListDistributions`, `cloudfront:GetDistribution` | the `cloudfront distribution` commands; the first also to sync the `distribution` type: without it `polyctl sync` syncs every other type and then fails, so add it to a policy written for 0.7.0 or earlier, or name the types with `--type` |
| `cloudfront:ListInvalidations`, `cloudfront:GetInvalidation` | the `cloudfront invalidation` commands, with the two above |
| `cloudfront:ListCachePolicies`, `cloudfront:ListOriginRequestPolicies`, `cloudfront:ListOriginAccessControls` | the names in `cloudfront distribution get` (ids are shown without them); the first two also `cloudfront policy list` and the policy flags, the last one an S3 origin |
| `cloudfront:CreateDistribution`, `cloudfront:TagResource` | `cloudfront distribution create`, with the policy and certificate permissions of `update`; a repeated `create` with `--tag` also needs `cloudfront:ListTagsForResource` |
| `cloudfront:UpdateDistribution` | `cloudfront distribution update`, `enable` and `disable`; a new certificate also needs `acm:ListCertificates` and `acm:DescribeCertificate` in `us-east-1` |
| `cloudfront:DeleteDistribution` | `cloudfront distribution delete`, with `cloudfront:UpdateDistribution` and `pricingplanmanager:ListSubscriptions` for an enabled one, and `cloudfront:ListDistributionTenants` for a multi-tenant one |
| `cloudfront:CreateInvalidation` | `cloudfront invalidation create` |
| `cloudfront:CreateOriginAccessControl` | giving a distribution an S3 origin |

## Common behavior

- **Profile**: `--profile` (must have an AWS account, else exit code 3) > the only profile that has one > [the rule of profiles](../accounts.md#profiles): a list covers every profile, a command on something that exists goes to the profile holding it, and a create asks or exits 5.
- **Region**: regional commands use the profile's region; `--region` picks another. Commands that take a name or id of an instance, volume, load balancer, certificate or database find the account and region themselves through the inventory (every enabled region is cached), so `--region` is rarely needed there. Route 53 and CloudFront are global: their commands have no `--region`.
- **Cache**: list commands read the local inventory and honour `--refresh` / `--offline`; writes always go to AWS. Inventory types: `zone`, `dns_record`, `domain`, `instance`, `key_pair`, `security_group`, `load_balancer`, `eip`, `db_instance`, `certificate`, `volume`, `distribution`. Snapshots are not cached.
- **Waiting**: commands with `--wait` also accept `--no-wait`; `--timeout <duration>` bounds the wait. A wait that runs out of time is exit code 1 with the resource's last status.
- **Confirmations**: destructive commands show what they will do and ask (default no). `--yes` skips the question; the non-interactive flow needs `--yes` (exit code 2 without). A declined confirmation is exit code 0. See [Confirmations](../interactive.md#confirmations).
- **Dry runs and reports**: write commands print a change report and support `--dry-run`; see [Dry runs and change reports](../configuration.md#dry-runs-and-change-reports). `ensure` commands are idempotent: they create or change only what differs, report `unchanged` for the rest, and never delete.
- **Empty results**: a list with no match prints an empty list (`[]` with `-o json`), a note on stderr, and exits 0. So does a `get` of something that is not there, which prints `null` with `-o json` ([Nothing found](../configuration.md#nothing-found)); to a command that changes something it is exit code 4. Several matches are exit code 5 (pass `--profile`, `--account`, `--region` or the id).
- Tags of `defaults.aws.tags` go on every resource polyctl creates.
- **Retries**: AWS calls are retried by the SDK (3 attempts, 5 for ACM). The creates that have no idempotency token (`CreateKeyPair` of a Windows instance, `ImportCertificate` of a new certificate, `CreateSnapshot`) are retried only when AWS refused the request for its rate; after a server-side error or a broken connection the request may have been carried out, so it is not sent again and the command fails (exit code 1) saying what may have been created: a key pair whose private key never reached polyctl (delete it before running create again), a certificate or a snapshot (list them before creating another).

## Accounts

A login made with an AWS profile (`--set method=profile`) works on **every AWS account** that the profiles of your shared AWS files (`~/.aws/config` and `~/.aws/credentials`) reach, and none of them is a default. The login asks nothing: it checks the credentials with one profile, its home profile (stored as `aws_profile`: `--set aws_profile`, else the previous login's, else `default`, else the others by name, the first that works), which says nothing about where new resources go. A login made with the AWS console or access keys works on its one account. The model is the one of Cloudflare accounts and GCP projects: [Accounts: Enabled and disabled](../accounts.md#enabled-and-disabled).

| | Covers |
| --- | --- |
| Inventory sync (`polyctl sync`, automatic refreshes), `find`, `inventory list` | every enabled account |
| Domain routing of the platform-neutral `dns`, `domain` and `cert` commands (DNS-01 validation included), `cert deploy` | every enabled account |
| `route53 zone list`, `route53domains list` and the `list` of `ec2`, `elbv2`, `acm`, `rds` and `cloudfront` | every enabled account, named in the `ACCOUNT` column |
| Looking a resource up by name or id (a hosted zone, a registered domain, an instance, a volume, a security group, a load balancer, a certificate, a DB instance, a CloudFront distribution) | every enabled account; an ARN names its own |
| Creating something (`ec2 instance create`, `ec2 key-pair import` / `ensure`, `ec2 security-group create` / `ensure`, `ec2 volume create`, `elbv2 ... create` / `ensure`, `acm certificate request` / `import`, `cloudfront distribution create`, `rds instance create` / `ensure`) | the account of `--account`, else the only enabled one; with several, a list on a terminal and exit code 5 in scripts. An `ensure` that finds what it names in one enabled account works there, and so does a `key-pair ensure` without `<name>` whose key a key pair of one enabled account holds. When an enabled account cannot be asked and no other holds it, the `ensure` fails with that account's error and creates nothing |

`--account <aws-profile|account-id>` replaces either column for one call: that account alone.

- **Which account a profile reaches** is asked of AWS (`sts:GetCallerIdentity`) and remembered for a day in the local inventory. Several profiles that reach one account count once: the account is worked on with the credentials of the first of them by name whose last check worked; when those are refused, the next profile of the account is tried. A profile whose credentials fail (an expired SSO session, for one) is left out with a note and asked again at the next command, so it is taken in again as soon as it works. `polyctl aws account list --refresh` asks AWS again.
- **Disabled accounts**: `aws account disable <aws-profile|account-id>...` leaves accounts out of every sync, list and lookup, and drops what the inventory cached of them; `aws account enable` takes them back (on a terminal, without arguments, it lists every account with the enabled ones ticked). They are stored as `disabled_accounts` in the login, which `auth login --set disabled_accounts=<id>,<id>` also sets. Any account can be disabled, the home profile's included; disabling every account is exit code 2, and naming an account id no profile reaches is exit code 4 (`enable` too).
- **No default**: a command that creates something puts it in the account `--account` names, else in the only enabled account. With several, a terminal lists them (a note names `--account` to skip the question next time) and the non-interactive flow exits with code 5, naming the accounts and `--account <aws-profile|account-id>`; `--dry-run` follows the same rule. `aws account current` shows the disabled accounts from the configuration alone.
- **`--account <aws-profile|account-id>`** on a `route53`, `route53domains`, `ec2`, `elbv2`, `acm`, `rds` or `cloudfront` command works on that one account for that call, a disabled one too: lookups search it alone, lists show its rows alone, and a create goes there. A name that is neither a profile that reaches an account nor an account id the login reaches is exit code 4.
- **Syncs** read every enabled account, several at a time. An account that fails keeps what the inventory held for it and is reported with the command that disables it; a sync fails only when every account failed.
- **Lists** show the rows of every enabled account, each in the region of its profile (or in `--region`), with an `ACCOUNT` column naming the profile used for the account. In JSON a row carries its polyctl `profile` and the account id: `account_id` (load balancers, target groups, security groups, volumes, certificates, DB instances, distributions), `account` (instances, key pairs), or `account` with `account_name` (hosted zones, registered domains; `extra.account_id` has the id too).
- **Lookups** by name or id search every enabled account; the same name in two accounts is exit code 5, with a hint to pass `--account`. An ARN names its account, and the command works there. Route 53 calls go to the account that holds the hosted zone or the registered domain, remembered for the run.
- `cert deploy` finds and prunes the imported ACM certificates of every enabled account.
- `account list` needs the network (exit code 6 with `--offline`). Columns: `ACCOUNT_ID`, `AWS_PROFILE` (the profile used for the account), `OTHER_PROFILES` (the other profiles that reach it), `REGION`, `ENABLED` (`yes` / `no`); stderr says `<n> accounts via aws/<profile>, <e> enabled, <d> disabled`. JSON is a list of `{"profile", "account_id", "aws_profile", "aws_profiles", "region", "enabled"}`, `aws_profiles` being every profile that reaches the account, the one used first (always a list). A disabled account no profile reaches any more is listed without a profile, with a note naming `polyctl aws account enable <id>`, which forgets it.
- `account current` reads the local configuration and the remembered accounts only (works with `--offline`). It shows the AWS login of every profile (of `--profile` alone when given), one row per profile, like a list: JSON and YAML are a list of `{"profile", "method", "account_id", "disabled_accounts"}` whatever the number of profiles (until 0.6.3 one object, of one profile, which was asked for when several have an AWS login); the table has the columns `PROFILE`, `METHOD`, `ACCOUNT_ID`, `DISABLED_ACCOUNTS` (`none` when nothing is disabled), `ACCESS_KEY` and `IAM_USER`; `account_id` is the one account of a console or access-key login, left out for a profile login, and `disabled_accounts` is always a list. A login made with `--create-key` (`method` `keys`) also has `access_key_id`, `iam_user` and `key_created_by` (`console`): the key polyctl created, its IAM user, and that polyctl created it with a console sign-in; the table shows `AKIA... (created by polyctl)`.
- With `--offline`, `enable` and `disable` work on the remembered accounts: a profile name is one polyctl has seen reach an account, an id is taken as it is, and whether the profiles still reach an account is not checked.
- `enable` and `disable` support `--dry-run`: the change report names `account/<id>` with `disabled` or `enabled`, and nothing is written, dropped or made due. `enable` takes accounts back and makes the cached sets of the login due ([routing rule 5](../commands.md#routing-rules)).
- A re-login (`auth login aws`) keeps the disabled accounts, the home profile's account included. `--set aws_profile=<name>` is still accepted: it names the home profile the login checks the credentials with. A `config.yaml` of an earlier release, whose `aws_profile` was the default profile, keeps loading; that profile is no longer a default.
- With a console or access-key login, `aws account enable` and `disable` are exit code 7 (`list` and `current` show the one account).

## Command overview

```text
aws whoami                                        # account, ARN, user id
aws account list [--refresh] | current            # the accounts of the login
aws account enable [<aws-profile|account-id>...] | disable <aws-profile|account-id>...
aws route53 zone list | zone get <zone-id|name>
aws route53 record list <zone> [<name>] [--type]
aws route53 record upsert <zone> <name> <type> <value>... [--ttl 300] [--priority <n>] [--set-identifier <id>]
aws route53 record delete <zone> [<name> [<type>]] [--set-identifier <id>] [--yes]   # deletes the whole record set
aws route53domains list | get <domain> | ns get <domain> | ns set <domain> <nameserver>...

aws ec2 instance list [--state <s>,...] [--type <t>,...] [--name <substring|pattern>] [--region <r>|all]
aws ec2 instance get <name|id> [--field <name>] [--include-terminated]
aws ec2 instance create <name> [--region <r>] [--type <type|size>] [--ami <id> | --os al2023|windows] [--arch x86_64|arm64]
                        [--subnet <id>] [--sg <id>]... [--key-pair <name>] [--ssh-key <key> | --ssh-key-file <path>]
                        [--disk <GB> [--disk-device /dev/sdb] [--disk-type gp3] [--disk-iops 3000] [--disk-throughput 125]]
                        [--public-ip[=false]] [--access[=false]] [--tag k=v]... [--key-file <rsa key>] [--password-timeout 20m]
                        [--no-wait] [--timeout 5m]
aws ec2 instance start|stop|reboot <name|id> [--wait [--timeout 5m]]      # stop: [--force]
aws ec2 instance resize <name|id> --type <type|size> [--start[=false]] [--wait-port <n>] [--timeout 5m]
aws ec2 instance delete <name|id> [--wait [--timeout 5m]]                 # alias: terminate
aws ec2 instance password <name|id> [--key-file <path>]                   # Windows login
aws ec2 instance ssh-key list|add|remove <name|id> ...                    # authorized_keys
aws ec2 instance access <name|id> [--ip <addr>] [--region <r>]           # open SSH / RDP to this machine
aws ec2 key-pair list | import <name> | ensure [<name>]   [--ssh-key <key> | --ssh-key-file <path>]
aws ec2 security-group list|get|create|delete|ensure ...
aws ec2 security-group rule add|remove <sg-id|name> --rule <rule>...
aws ec2 volume list|get|create|resize|attach|detach|delete ...
aws ec2 snapshot list|create ...

aws elbv2 load-balancer list|get|create|update|delete|ensure ...
aws elbv2 target-group list|get|create|update|delete ...
aws elbv2 listener list|get|create|update|delete ...

aws acm certificate list|get|request|import ...
aws acm certificate delete <domain|arn> [--key-type <t>,...] [--region <r>] [--yes]

aws rds instance list|get|create|start|stop|resize|delete|ensure ...

aws cloudfront distribution list | get <name>
aws cloudfront distribution create --origin <host> [--alias <domain>]... [--certificate <domain|arn>] [--disabled] [--tag k=v]...
                        [the settings of update] [--no-wait] [--timeout 30m]
aws cloudfront distribution update <name> [--origin <host>] [--origin-id <id>] [--origin-protocol <p>] [--origin-path <path>]
                        [--alias <domain>]... [--add-alias <domain>]... [--remove-alias <domain>]... [--certificate <domain|arn>]
                        [--min-tls <policy>] [--cache-policy <name>] [--origin-request-policy <name>|none] [--viewer-protocol <p>]
                        [--price-class all|200|100] [--default-root-object <name>] [--comment <text>] [--wait [--timeout 30m]]
aws cloudfront distribution enable|disable <name> [--wait [--timeout 30m]]
aws cloudfront distribution delete <name> [--no-wait] [--timeout 30m] [--yes]
aws cloudfront invalidation list <name> | get <name> <invalidation-id>
aws cloudfront invalidation create <name> <path>... [--no-wait] [--timeout 10m]
aws cloudfront policy list [--type cache|origin-request]
```

Every regional command takes `--region <r>`. Run `polyctl aws <command> --help` for the full flag list of each command.

## Route 53 and Route 53 Domains

Route 53 stores a record set (name + type) with several values. polyctl shows **one record per value**, in the inventory and in `dns list`, with the id `<zone-id>|<TYPE>|<name>|<set-identifier>|<value>` (each part URL-encoded). Updating or deleting one such record rewrites the whole set with that value changed or removed.

- The record is written like a zone file line: `polyctl aws route53 record upsert example.com www A 203.0.113.10 203.0.113.11`. `<name>` is relative to the zone (`www`, `a.b`), `@` for the zone apex, or a full name inside the zone; `<type>` is case-insensitive; each `<value>` is one argument (quote one that contains spaces, and put `--` before one that starts with `-`).
- `record upsert` replaces the whole set with the values given, and prints the command that sets the former ones again (`to go back: ...`). `--ttl 0` keeps the existing TTL (300 for a new set). `--priority` applies to MX values that do not start with one (`"10 mail.example.com"`); an SRV value starts with its own. The types Route 53 writes and their value forms: [Record types](../commands.md#record-types).
- `record delete` deletes the whole record set of `<name>` and `<type>`. It lists the values and asks first ([Confirmations](../interactive.md#confirmations)); the non-interactive flow needs `--yes`. A set that does not exist is exit code 4 and asks nothing. Where nothing can be asked, a missing `--yes` is reported before anything is read when `<name>` and `<type>` are given, and for a `<name>` alone once it is known to mean one record set.
- `<type>` of `record delete` is needed only to tell record sets apart: a name with one record set needs none. A name with record sets of several types is not deleted as a whole: a terminal offers its record sets to pick one, and the non-interactive flow names the types and exits with code 5, also with `--yes`. The SOA and NS sets of the zone apex are not meant by `@` alone.
- A wrong number of record arguments is exit code 2, and the message shows the usage (`usage: polyctl aws route53 record upsert <zone> <name> <type> <value>...`). On a terminal, what is left out is asked in the order zone, name, type, value: the record may stop after the zone, the name or the type. The name is chosen from the names the zone already has, `@` for the apex, or typed in (it is never taken to be the apex without asking); the type from the types the platform writes, the one the name already has preselected. `record upsert` shows the current values of the set, proposes the first and asks for values until one is left empty. `record delete` with only `<zone>` offers the record sets of the zone.
- Former form (0.5.x): `record upsert` still reads the record from `--name`, `--type` and `--value` (repeated for several values), `record delete` from `--name` and `--type` (without `--name`, the zone apex; on a terminal `record upsert` asks for the name instead; `--type` is optional as `<type>` is). These flags are no longer listed in the help. A positional record together with one of them is exit code 2.
- Routing-policy sets (weighted, latency, failover, geolocation...) share a name and type and differ by their set identifier: `record upsert` and `record delete` take `--set-identifier <id>`, and the interactive pick of `record delete` offers each set with its identifier, also when only `<name>` is given. Without `--set-identifier`, a name and type that hold only routing-policy sets are a list to choose from on a terminal (for `record upsert` and `record delete`), and ambiguous in the non-interactive flow (exit code 5, the identifiers listed). Beside a `<name>` alone, `--set-identifier` says which set is meant: only the sets with that identifier count for the name, and only those are offered. An updated set keeps its routing policy; `record upsert` sets no policy, so it cannot create a routing-policy set, and an identifier that does not exist is exit code 4.
- Values are written in the form Route 53 requires: TXT and SPF text in double quotes (split into strings of at most 255 characters, control characters and bytes outside ASCII as `\ooo` octal escapes), and the value part of a CAA record in double quotes (`0 issue letsencrypt.org` is written as `0 issue "letsencrypt.org"`), inner quotes and backslashes escaped. A value given with its quotes is written as is. So the same `dns ensure` spec works on Route 53 and on the other platforms, and its read-back compares equal.
- `route53domains` is the registrar group: `list`, `get`, `ns get`, `ns set`. `list` reads the local inventory; `get` and `ns get` read the domain from AWS every time and show the inventory's copy with `--offline`, as `route53 zone get` does for a hosted zone.

## EC2 instances

Instances are named by their Name tag or id. `get`, `start`, `stop`, `reboot`, `resize` and `delete` find the account and region themselves; terminated instances are never picked. Several live instances of one name: a list to choose from on a terminal, exit code 5 in the non-interactive flow (pass `--profile` or the id). None: exit code 4.

The lookup covers the AWS account of every profile (`--profile` limits it to one): the inventory tells which account and region hold an instance of that name or id (the stale accounts are synced once when it does not know), and that account is then asked live, because an inventory row may be stale and a terminated instance stays visible for a while. When no account holds a live one, the remaining accounts are asked in their default region. `--region` asks every account of every profile (or of `--profile`) in that region only.

**list** shows the profile's region from the inventory, and a note says how many instances the inventory holds in other regions; `--region all` lists every region. `--region <r>`, and a filter without `--region all`, ask AWS. `--state` (`running`, `stopped`, `stopping`, `pending`, `terminated`, `shutting-down`) and `--type` take comma-separated values; `--name` matches Name tags containing the value (`*` / `?` make it an EC2 wildcard pattern). All filters must match.

**get** shows the instance with addresses, network, key pair and volumes. `--field <name>` prints one raw value for scripts (field names in `--help`); an empty value (no public IP on a stopped instance) is exit code 1. `--include-terminated` also finds a terminated instance.

**create `<name>`**

```sh
polyctl aws ec2 instance create site-new --region eu-west-1 --type 2H4G --ssh-key-file ~/.ssh/id_ed25519.pub --key-pair ops
polyctl aws ec2 instance create win-1 --os windows --type t3.large
polyctl aws ec2 instance create site-new --region eu-west-1 --subnet subnet-0def --type c6a.xlarge --disk 400 --dry-run
```

- A name used by a non-terminated instance in the region is exit code 1.
- **Region**: `--region`, else `defaults.aws.region`; the region of the login is not used, because the subnets, zones and sizes all depend on the region. A terminal asks for it among the enabled regions of the account (the region most of the profile's instances are in preselected, else the login's; an account with one region is not asked); the non-interactive flow is exit code 2.
- **Subnet**: `--subnet` or `defaults.aws.subnet_id`. Without one the instance goes to a default subnet (of the default VPC) in a zone that offers the type, the one with the most free addresses, as the console's "No preference"; the report names it. A region without a default subnet, or whose zones with one do not offer the type, is exit code 2 naming `--subnet`. A terminal lists `No preference` (preselected, when the region has default subnets) and the available subnets of the region; pick a subnet to place the instance next to another one.
- Defaults: `--type`, `--sg`, `--key-pair` come from `defaults.aws.instance_type`, `security_group_ids`, `key_name`. A terminal asks for a missing name (checked as it is typed) and type (the T3 sizes offered in the subnet's zone, or in the region with `No preference`, or a size or type typed in); the non-interactive flow is exit code 2. No security group means the VPC's default group.
- **A key pair is required for Linux**: polyctl never sets a password. Give `--key-pair`, `--ssh-key` or `--ssh-key-file` (or set `defaults.aws.key_name`); a terminal otherwise offers the region's key pairs or importing one, the non-interactive flow is exit code 2. `--ssh-key` / `--ssh-key-file` reuse the key pair holding that key, or import it under `--key-pair` (the rules of `key-pair ensure`).
- Image: `--ami`, or the latest Amazon Linux 2023 for `--arch` (x86_64 by default; arm64 only for types that run nothing else, such as `t4g.small`). `--os windows` uses the newest Windows Server English Full Base (x86_64; arm64 is exit code 2). Mac types need `--ami` (exit code 7). No suitable image is exit code 4. An `--ami` whose platform is `windows` makes a Windows instance too.
  - The Amazon Linux image is the one the SSM parameter `al2023-ami-kernel-default-<arch>` names. When the parameter cannot be read or its image is not available, it is the newest standard Amazon image named `al2023-ami-2023.*-kernel-*-<arch>` of any kernel line (highest release, then latest creation time; minimal images excluded), so the two may use different kernels. A default image is always available and not deprecated.
  - The Windows image is the one of the highest year among the public SSM parameters `/aws/service/ami-windows-latest/Windows_Server-<year>-English-Full-Base`; when they cannot be read or that image is not available, the newest available, not deprecated Amazon image named `Windows_Server-<year>-English-Full-Base-<date>`.
  - polyctl never proposes or picks arm64 by itself: a size resolves to an x86_64 type.
- Windows: the instance logs in as Administrator with the password it generates at its first boot, which AWS encrypts with the public key of the instance's RSA key pair. polyctl creates an RSA key pair (named by `naming.aws_windows_key_pair`, `{name}-win`; one of that name already is exit code 2) and stores its private key encrypted in its database, never printed. Once the instance runs it asks for the password (`GetPasswordData`) every 15 seconds, up to `--password-timeout` (20 minutes by default), decrypts it and stores the login (see [Instance login credentials](../instances.md)). `--key-file <path>` (an unencrypted RSA private key, PEM or OpenSSH) launches with your own RSA key pair instead: the key pair that holds its public key, imported under `--key-pair` when none does; that private key is never stored. `--key-pair` without `--key-file` asks a terminal for the path of the private key. `--ssh-key`, `--ssh-key-file`, and `--key-pair` without `--key-file` are exit code 2 for Windows; `--key-file` is exit code 2 for Linux; `defaults.aws.key_name` is ignored. When RunInstances is refused, the key pair polyctl created is deleted again.
- A RunInstances whose result is unknown (the connection failed after every retry, a server-side error) is asked again a few times with the same client token, which AWS answers with the instance an earlier attempt launched. If the result stays unknown the command fails (exit code 1) saying the instance may already exist; for Windows the key pair is kept and its private key stored under the instance name, so `password <name>` fetches the password once the instance shows up (the login then moves to the instance id). An instance of the name that request did not launch (another client token) is exit code 4. Running create again while the kept key pair exists is exit code 2 with what to do: if no instance of the name exists, delete the key pair in AWS first. A key pair of the name that no earlier create kept is exit code 2 as well: pass `--key-pair <name> --key-file <its private key>`, or, without its private key, delete it in AWS and run create again. A later create of the name that succeeds removes that stored login.
- `--disk <GB>` adds a data disk (`/dev/sdb`, gp3, 3000 IOPS, 125 MiB/s; io1/io2 need `--disk-iops`). **The data disk is kept when the instance is deleted.** Encryption follows the account's EBS default.
- One network interface, public IP unless `--public-ip=false`. Tags: Name, `defaults.aws.tags`, `--tag`, on the instance and its volumes.
- **Login port**: unless `--access=false` (or `defaults.aws.access: false`), SSH (Windows: RDP) is opened to this machine's public IP through the security group `polyctl-bastion-ssh` (`-rdp`) of the subnet's VPC, tagged `polyctl:managed=true`, created once per VPC and added to the instance's groups (without `--sg`, the VPC's default group is named next to it). See [Opening the login port](../instances.md#opening-the-login-port). The quota of security groups per network interface (5 by default, adjustable) is AWS's to enforce: a launch over it is exit code 1 (`SecurityGroupsPerInstanceLimitExceeded`).
- Waits until running and prints public and private IP. `--dry-run` resolves image and type and reports `would create`.

Waits on EC2 instances, EBS volumes and RDS instances ride out up to two failed polls in a row (throttling, a network error); the third in a row, or a credential error, ends the wait with that error.

**start / stop** — an instance already in the target state is `unchanged`. `stop` asks for confirmation; `--force` skips the clean shutdown. A `pending` instance is first waited for (at most `--timeout`) until it is running, because AWS refuses to stop an instance that never ran. A refused stop is reported with the exit code of its error (3 for missing permission, 4 for a missing instance). `--wait` waits for running (and prints addresses) or stopped, asking every 5 seconds, at most `--timeout`.

**reboot** reboots a running instance and starts a stopped one (other states: exit code 1). A started instance gets a new public IP unless it has an Elastic IP. A reboot leaves no state to wait for: `--wait` applies to the start of a stopped instance only.

**resize `--type <type|size>`** — checks the type first (unknown: exit code 2; other architecture or not offered in the zone: exit code 1), then stops a running instance (after confirmation), changes the type and starts it again. The instance ends in its previous power state; `--start` / `--start=false` override that. Without an Elastic IP the public IP changes (shown as `public ip <old> -> <new>`). `--wait-port <n>` waits until the port accepts connections (22 for SSH, 3389 for RDP). If the type change fails, the instance stays stopped with its old type; run the command again to continue. Each step (stop, start) waits with 5 second polls, `--timeout` each. A terminal asks for a missing `--type`. A gradual path that works well: `c6a.large` (2 vCPU, 4 GiB), `c6a.xlarge`, `c6a.2xlarge`, `c6a.4xlarge`; burstable `t3` types can stall under steady load.

**delete** (alias `terminate`) — shows which volumes go with the instance (the root volume) and which stay (data volumes, which keep costing money), then asks. Termination protection is exit code 1 with the command to switch it off; polyctl never switches it off. Elastic IPs and snapshots are not deleted. The stored Windows login and the key pair polyctl created for the instance are removed once the termination is requested (the key pair only when the instance still uses it; a key pair of yours is never deleted). An instance that is terminated already is reported `unchanged`. `--wait` waits until it is terminated.

**password `<name|id>` `[--key-file <path>]`** (Windows; shared behaviour in [Instances](../instances.md#windows-passwords)) shows the stored login. With nothing stored it asks AWS again (`GetPasswordData`) and decrypts with the stored private key or `--key-file`, then stores the password. `--key-file` also works for a Windows instance polyctl did not create. A password AWS has not generated yet is exit code 4 ("try again in a few minutes"); nothing stored and no `--key-file` (or a key pair of yours without `--key-file`) is exit code 4 with a hint. ED25519 key pairs cannot decrypt Windows passwords.

**access `<name|id>` `[--ip <addr>]`** (shared behaviour in [Instances](../instances.md#opening-the-login-port)) opens SSH (Windows: RDP) of an existing instance to this machine's public IP: the bastion group of the instance's VPC gets this machine's entry and is attached next to the instance's other groups (`ModifyInstanceAttribute`). An instance with several network interfaces is refused before anything changes (exit code 7), unless the groups of the interface that holds its public IP (else the primary one) already let the address in or hold the bastion group; groups of its other interfaces do not count. An instance at its quota of groups per network interface is exit code 1 when the group is attached.

**ssh-key list|add|remove** (shared behaviour in [Instances](../instances.md#managing-ssh-keys)) edits `~/.ssh/authorized_keys` over SSH or AWS temporary access; the instance must be running.

- **Login users** follow the image (`ec2:DescribeImages`): `ec2-user` for Amazon Linux, Oracle Linux, FreeBSD and macOS; `ubuntu` for Ubuntu; `admin` for Debian; `centos` then `ec2-user` for CentOS; `fedora` then `ec2-user` for Fedora; `ec2-user` then `root` for RHEL and SUSE; `rocky` for Rocky Linux; `bitnami` for Bitnami. Other or unreadable images try `ec2-user`, `ubuntu`, `admin`, `centos`, `rocky`, `fedora`, `bitnami`, `root` in turn. `--login-user` skips this.
- **Key pair**: the instance's `KeyName`. If that key pair was deleted, no local key is tried.
- **Temporary access**, in this order:
  - **Systems Manager Run Command** (`AWS-RunShellScript`): needs the SSM Agent online (preinstalled on Amazon Linux 2/2023 and Ubuntu Server images) and an instance profile that allows Systems Manager (such as `AmazonSSMManagedInstanceCore`, or Default Host Management Configuration). No network path to the instance is needed. A command whose result cannot be read was sent and may have run.
  - **EC2 Instance Connect**: pushes a one-time key valid for 60 seconds, then logs in over SSH, so the security group must let you reach port 22. Needs EC2 Instance Connect on the image (Amazon Linux 2023, Amazon Linux 2 since 2019-06, Ubuntu 20.04+; minimal and ECS-optimized Amazon Linux, Debian, RHEL and SUSE need it installed).
  - Both denied: exit code 3. One denied and the other unusable: exit code 1, with both reasons.
- **IAM actions**: `ec2:DescribeInstances`, `ec2:DescribeImages`, `ec2:DescribeKeyPairs`; for temporary access `ssm:DescribeInstanceInformation`, `ssm:SendCommand` (on the instance and on `arn:aws:ssm:<region>::document/AWS-RunShellScript`), `ssm:GetCommandInvocation` and `ec2-instance-connect:SendSSHPublicKey` (on the instance).

Errors: missing capacity (`InsufficientInstanceCapacity`) and exhausted quotas (`VcpuLimitExceeded`, `InstanceLimitExceeded`) are exit code 1 with advice.

## Instance sizes

`--type` of `create` and `resize` (and `defaults.aws.instance_type`) accepts a size `<cores>H<memory>G`, such as `2H4G`, `4H8G` or `2H0.5G`. A size is resolved on every run (also with `--dry-run`) in the subnet's or instance's availability zone:

1. The T3 type of exactly that shape, if offered: `t3.nano` (2H0.5G), `t3.micro` (2H1G), `t3.small` (2H2G), `t3.medium` (2H4G), `t3.large` (2H8G), `t3.xlarge` (4H16G), `t3.2xlarge` (8H32G).
2. Otherwise a current-generation x86_64 type with exactly that vCPU count and memory, by family: `t3`, `t3a`, `m7i`, `m6i`, `c7i`, `c6i`, `r7i`, `r6i`, `m5`, `c5`, `r5`, then the rest alphabetically. Prices are not compared.

The choice is printed on stderr (`2H4G -> t3.medium (ap-east-1a, T3 preset)`). Sizes always resolve to x86_64; arm64 needs an exact type (a size with `--arch arm64` is exit code 2). No fit is exit code 4. On `resize`, an instance that already has that shape is `unchanged`.

## EC2 key pairs

Key pairs belong to one region (`--region`, default the profile's). AWS accepts RSA and ED25519 public keys only; others are exit code 2.

- `--ssh-key` takes the public key line itself, `--ssh-key-file` a file holding it (`~` expanded). A path in `--ssh-key`, both flags, a private key or invalid text are exit code 2. Public keys are never printed in full.
- `key-pair list` shows name, type, fingerprint and creation time. `fingerprint` in JSON is what AWS reports (base64 SHA-256 for ED25519; hex MD5 for imported RSA, SHA-1 for AWS-generated RSA); the table prefixes ED25519 fingerprints with `SHA256:`.
- `key-pair import <name>` imports a key. A taken name is exit code 2; existing key pairs are never replaced. On a terminal a missing key is picked from `~/.ssh/*.pub` (type, fingerprint and comment shown, keys already registered marked), given as a path or typed in as one line. A key that a key pair already holds is pointed out: using that key pair imports nothing (`unchanged`, exit code 0), or the key is imported again when asked to. A missing `<name>` is asked for and checked as it is typed.
- `key-pair ensure [<name>]` reuses a key pair that already holds the key (`unchanged`, under its own name), otherwise imports it as `<name>`. Without `<name>` a terminal asks for one; the non-interactive flow is exit code 2 (no name is ever invented). The same key under several names: `<name>` picks one, else a terminal asks, else exit code 5. A `<name>` that exists with another key is exit code 2. With `<name>` and no key, an existing key pair is used; a missing one needs a public key (asked for on a terminal, exit code 2 otherwise).
- There is no `key-pair delete`.

## EC2 security groups

Groups belong to one region and VPC. A group is named by id (`sg-...`) or name; a name is looked up in `--vpc`, else `defaults.aws.vpc_id`, else every VPC of the region (a name in several VPCs is exit code 5). A malformed id is exit code 2. An id is looked up in the account whose inventory holds it when `--profile` and `--region` are not given. On a terminal a missing group is picked from the groups of every enabled account of every selected profile, each in `--region` or its own region (and in `--vpc` or `defaults.aws.vpc_id` when set), without a question of the account first; a name in several VPCs is picked from those groups.

**Rule format**: `<protocol>:<port|from-to|alias|all>:<source>`

- protocol: `tcp`, `udp`, `icmp`, `all`
- port: a number, a range (`8000-8999`, `ssh-http`), `all` (every port: `icmp:all`, `all:all`, and `tcp:all` / `udp:all` for 1-65535), or an alias: `ssh`, `telnet`, `smtp`, `dns`, `http`, `pop3`, `imap`, `https`, `smb`, `mssql`, `mysql`, `rdp`, `postgresql`/`postgres`, `redis`, `elasticsearch`/`elastic`, `mongodb`/`mongo`
- source: an IPv4/IPv6 CIDR (a bare address gets `/32` or `/128`) or a security group id of the same account. ICMP from an IPv6 source is ICMPv6.

Examples: `tcp:https:0.0.0.0/0`, `tcp:22:10.0.0.0/8`, `icmp:all:::/0`. Rules are compared by protocol, ports and source, not description. Only ingress rules are managed; new groups keep the AWS default allow-all egress.

- `list` reads the inventory; `--region`, `--vpc`, `--name` (`*` wildcard) and `--instance` ask AWS. `RULES` counts the ingress rules, one per source.
- `get` shows the group, its ingress rules and the instances using it.
- `create <name>` creates the group in `--vpc` (default `defaults.aws.vpc_id`; neither: exit code 2) with `--description` (default `auto created <name>`; AWS cannot change it later) and the `--rule` rules, each with `--rule-description`. An existing name is exit code 1 (use `ensure`). Names may not start with `sg-`; names and descriptions are ASCII, at most 255 characters. New groups are tagged `Name=<name>` and `polyctl:managed=true`.
- `ensure <name> [--instance <name|id>]` creates the group if missing, adds missing rules and attaches the group to the instance, keeping the instance's other groups. Rules are never removed, and the missing ones are added in one call. VPC: `--vpc`, else the instance's, else `defaults.aws.vpc_id`; none is exit code 2 (a terminal asks), and a `--vpc` other than the instance's is exit code 2. The instance is found like `instance get` finds it. An instance with 5 groups already (the default quota) is exit code 1; one with several network interfaces exit code 7.
- `rule add` adds rules to an existing group (a missing group is exit code 4), in one call; rules already present, whatever their description, are `unchanged`. Without `--rule` a terminal offers common rules and typing your own. `rule remove` removes the listed rules after confirmation; rules that are not there are `unchanged`, and nothing to remove asks nothing. Without `--rule` a terminal lists the rules of the group for a multiple choice.
- `delete` asks for confirmation. A group still attached or referenced by another group's rule is exit code 1 (`DependencyViolation`); a VPC's default group is refused. A group that is gone by the time it is deleted is reported `unchanged`.

Quotas (`RulesPerSecurityGroupLimitExceeded`: 60 ingress rules per group by default, IPv4 and IPv6 counted apart; `SecurityGroupsPerInstanceLimitExceeded`) are exit code 1.

## EBS volumes and snapshots

Volumes are named by id (`vol-...`) or Name tag. An id is looked up in the inventory, which holds the volumes of every enabled region of every selected account (synced once when it does not know the id); with `--region` that region is asked directly, of the profile whose inventory holds the id, else of every enabled account of every profile (found nowhere: [Nothing found](../configuration.md#nothing-found)). A Name tag is looked up live in the default region of each selected account, or in `--region`; several volumes of one name are a list to choose from on a terminal and exit code 5 otherwise. On a terminal a missing volume is picked from the inventory.

- `volume list` reads the profile's region live (`--offline`: from the inventory). Filters: `--instance`, `--state` (`available` lists unattached volumes, such as data disks left by deleted instances), `--az`, `--name` (`*` / `?`).
- `volume get` shows a volume, its attachments (with the instance names) and its latest modification (state, progress, original and target size and type). AWS keeps only the latest modification of a volume, for a limited time. With `--offline` the inventory's copy is shown, without the modification.
- `volume create [<name>]` — `--size <GB>` for an empty volume, or `--from-snapshot <snap-id>` (`--size` may only grow it). One of `--az` or `--instance` is required (the volume must be in the instance's zone). Type `gp3` (3000 IOPS, 125 MiB/s) by default; `io1` / `io2` need `--iops`; `gp2`, `st1`, `sc1` take neither IOPS nor throughput. A name already used in the region is exit code 1; without `<name>` the volume has no Name tag (`--tag Name=...` also names it). A `--size` smaller than the snapshot is exit code 2 (AWS would silently use the snapshot's size). Without `--instance` the volume goes to the account of the selected profile, in the region of `--az`. Encryption follows the snapshot or the account's EBS default. On a terminal a missing source (snapshot or size) and a missing placement (zone or instance) are asked for. `--wait` waits until the volume is available (5 second polls; the `error` state fails).
- `volume resize` — `--size` (grow only), `--type`, `--iops`, `--throughput`; only given fields change. Pick the volume by id/name or by `--instance [--device]` (default: the root device); an instance with several volumes, none attached as that device, is a pick on a terminal and exit code 5 otherwise, naming the volumes. Waits until `optimizing` (`--wait-complete`: until `completed`, which can take hours; timeout then defaults to 6h). AWS allows one modification about every six hours (`VolumeModificationRateExceeded`, exit code 1); a modification still in progress is exit code 1. When every field given is as asked already, the volume is `unchanged` and nothing is sent: AWS would accept such a request and count it against the rate limit. AWS checks the IOPS and throughput ranges. A smaller `--size` is exit code 2. Without a change, a terminal asks for the new size. **polyctl does not grow the partition or file system**: it prints the commands to run inside the instance, such as `sudo growpart /dev/nvme0n1 1 && sudo xfs_growfs /`.
- `volume attach <vol> --instance <name|id> [--device /dev/sdb]` — same account, region and zone required (exit code 1). A device already in use is exit code 2. Inside a Nitro instance the volume appears as `/dev/nvme1n1` or similar; mounting is up to you. A volume still being created is waited for first; one attached to that instance as that device already is `unchanged`, one attached elsewhere is exit code 1 (detach it first). `attach` waits until the volume is attached (5 second polls, `--timeout` 5m; `--no-wait` returns at once). A volume restored from a snapshot loads its blocks from S3 on first access, which makes the first reads slow. On a terminal a missing volume is picked from the available ones and a missing `--instance` from the instances of its zone.
- `volume detach <vol>` — unmount it first; asks for confirmation. Root volumes are exit code 1 (stop or terminate the instance instead). `--force` can lose data and needs `--yes`: use it only when a normal detach is stuck. A volume attached to nothing is `unchanged`, as is one being detached already (detach waits for it). `detach` waits until the volume is available (5 second polls, `--timeout` 5m; `--no-wait` returns at once).
- `volume delete <vol>` — shows the latest snapshot (or warns there is none) and asks. Attached volumes are exit code 1 (the data volumes of a terminating instance stay in use until it is terminated). A volume being deleted, or one that is gone, is `unchanged`. Snapshots are kept.
- `snapshot list` lists snapshots the account owns in the region, newest first, read live (public snapshots of other accounts are never listed). Filters: `--volume` (also a deleted volume's id), `--state`, `--name`, `--latest` (newest completed). `--offline` is exit code 6.
- `snapshot create <vol>` — named `<volume-name>-<UTC time>` unless `--tag Name=...`. Snapshots are crash-consistent: stop writes or unmount first for a clean copy. One pending snapshot per volume at a time (exit code 1). `--wait` waits until completed (15 second polls, default timeout 30m; the `error` state fails). The tags of `defaults.aws.tags` and `--tag` go on the snapshot. Deleting and copying snapshots are not supported.

Read a snapshot on a temporary instance:

```sh
polyctl aws ec2 instance create tmp --wait
polyctl aws ec2 volume create data --from-snapshot snap-0aaa --instance tmp --wait
polyctl aws ec2 volume attach data --instance tmp
# ... work ...
polyctl aws ec2 instance delete tmp --yes --wait
polyctl aws ec2 volume delete data --yes
```

Errors: AWS parameter errors are exit code 2; `VolumeLimitExceeded`, `InvalidVolume.ZoneMismatch`, `VolumeInUse` and `IncorrectState` are exit code 1.

## Elastic Load Balancing v2

Covers Network and Application Load Balancers, target groups and listeners. A load balancer is named by name, ARN or DNS name and found across accounts and regions; a listener is its ARN or `<lb>:<port>`.

Names are unique within an account and region only. Without `--region` the inventory tells which account and region hold a load balancer (the load balancers are synced once when it does not know the name), and every hit is checked with AWS; when nothing is found that way, every selected account is asked in its default region, or in the region of a DNS name. Several matches are asked about on a terminal and exit code 5 otherwise (pass the ARN, `--profile` or `--region`). With `--region`, the profile whose inventory holds the name is used, else every profile is asked in that region, and then its accounts. An ARN is read in the account it names, through `--profile`, the only profile, or the profile whose login reaches that account (every profile is asked when none is known to); an account the login does not reach is exit code 4. Target groups are looked up in every profile (of `--profile` alone; several holders are a pick on a terminal and exit code 5 otherwise), in each account's region, in `--region`, or in the region of an ARN; another `--region` than the one of an ARN is exit code 2.

### Put a Network Load Balancer in front of an instance

```sh
polyctl aws elbv2 load-balancer ensure site-w01 --instance site-w01 --dry-run
polyctl aws elbv2 load-balancer ensure site-w01 --instance site-w01 --listener tcp:80 --listener tcp:443
```

`load-balancer ensure <name> --instance <name|id>` makes sure that for every `--listener tcp:<port>` (default `tcp:80` and `tcp:443`; `--skip-https` means `tcp:80` only) a TCP target group holds the instance and a Network Load Balancer forwards that port to it. A second run changes nothing.

- Names come from `naming.aws_elbv2_load_balancer` (`{name}-lb`) and `naming.aws_elbv2_target_group` (`{name}-{port}-target`). Names are at most 32 letters, digits and hyphens, so with the defaults `<name>` can have at most 21 characters for ports up to 999, and one less for each further digit of a port (20 for `tcp:3306`, 19 for `tcp:33060`); every name is checked before anything is written (exit code 2). Changing a template makes `ensure` build a new set.
- On a terminal a missing `--instance` is chosen from the running instances, and a missing `<name>` is asked for with the instance's name proposed.
- The instance must be running. Target groups are created in its VPC: TCP on the listener port, with a TCP health check on the traffic port at the AWS default interval. `--target-type ip` registers its private address instead of its id. An existing target group with another protocol, port, VPC or target type is exit code 1 before anything is written.
- A new load balancer is internet-facing, in the instance's subnet or `--subnet` (which must include the instance's zone), with `--sg` or `defaults.aws.elb_security_group_ids`. **A Network Load Balancer created without security groups can never get any.** An existing one must be a network load balancer in the instance's VPC and zone; its scheme and subnets are left as they are, and when it has no security groups and some are asked for, that is reported `skipped`.
- Listeners pointing elsewhere are modified in place, never deleted.
- Nothing is rolled back on failure; run `ensure` again to continue.
- A new load balancer is waited for until it is active (15 second polls, `--timeout 10m`; `--no-wait` returns at once), then its DNS name is resolved (retried for a minute). Prints the DNS name and its addresses (`# load balancer` block). `--wait-healthy` also waits until the instance is healthy in every target group; it cannot be combined with `--no-wait`.
- `-o json` adds `"load_balancer": {"name", "arn", "type", "scheme", "state", "vpc_id", "dns_name", "ips", "listeners": [{"port", "protocol", "target_group"}]}` to the report.
- Client addresses reach the instance unchanged: open the listener ports in the instance's security group (`aws ec2 security-group ensure ... --rule tcp:80:0.0.0.0/0`). TLS on 443 passes through to the instance.
- `--type application` and protocols other than `tcp` are exit code 7; build Application Load Balancers with `create`, `target-group` and `listener`.

### Load balancers

- `list` reads the inventory of the profile's region, with a note of what it holds in other regions; `--region all` lists every region, `--region <r>` asks AWS. `--type`, `--name` (`*` / `?`) filter.
- `get` shows zones, security groups, attributes, listeners, target groups and the health of every target (`healthy`, `unhealthy`, `initial`, `draining`, `unused`, `unavailable`).
- `create <name> --type network|application --subnet <id>...` — `--scheme` (default `internet-facing`), `--ip-address-type` (default `ipv4`), `--sg`. An existing name is exit code 1. New resources are tagged `polyctl:managed=true`. `--wait` waits until active (about 2-3 minutes). On a terminal a missing name, type and subnets are asked for (the VPC is `defaults.aws.vpc_id`, or chosen; one subnet per availability zone), and with the subnets the security groups of that VPC.
- `update` changes only what its flags name: `--sg` and `--subnet` replace the lists, `--ip-address-type`, `--deletion-protection[=false]`, `--cross-zone[=false]`. No flag is exit code 2; on a terminal you then choose what to change and its new value. A Network Load Balancer created without security groups can never get any (exit code 1), the security groups cannot all be removed, and `dualstack` needs subnets with an IPv6 block.
- `delete` asks for confirmation. Listeners go with it; target groups stay unless `--cascade`, which deletes them after the load balancer, retrying for up to a minute while AWS still reports them in use (groups still used by another load balancer are skipped with a warning). Deletion protection is exit code 1; polyctl never switches it off (`update --deletion-protection=false` does). `--wait` waits until the load balancer is no longer listed.

### Target groups and listeners

- `target-group list [--lb] [--vpc]`, `target-group get`. On a terminal a missing target group of `get`, `update` or `delete` is picked from those of every enabled account of every selected profile, each in `--region` or its own region.
- `target-group create <name> --protocol <p> --port <n>` — VPC from `--vpc` or `defaults.aws.vpc_id`; `--target-type instance|ip`; health check via `--health-check-protocol`, `--health-check-port`, `--health-check-interval` (5-300 s); `--target <id>[:<port>]` registers targets (`[2001:db8::1]:80` for IPv6). An existing name is exit code 1. On a terminal a missing name, protocol, port and VPC are asked for.
- `target-group update` — `--add-target`, `--remove-target`, or `--set-target` (exactly these targets on the ports named; not combinable with the other two); health check protocol and interval. Protocol, port, VPC and target type cannot change. Deregistered targets drain first (300 s by default) and show as `draining` until then. Without a flag, a terminal asks whether to register targets (the running instances of the group's VPC that are not registered yet) or to deregister some.
- `target-group delete` asks; a group still in use is exit code 1.
- `listener create <lb> --protocol <p> --port <n> --target-group <name|arn>` — `TLS` / `HTTPS` need `--cert <acm-arn>`; a terminal offers the issued, unexpired ACM certificates of the region of every key type. An existing port is exit code 1 (use `update`). A terminal asks for what is missing: the load balancer (the active ones), the protocol, the port, the target group (those that fit the load balancer, or a new one, which is created first with instance targets and the AWS health check) and the certificate.
- `listener update` changes the target group (`--target-group`), the protocol (`--protocol`) and the default certificate of a `TLS` / `HTTPS` listener (`--cert <acm-arn>`, of the same region) in place, and reports what is set already as `unchanged`; without a flag, a terminal offers the other target groups that fit. A listener without a certificate cannot become `TLS` or `HTTPS`: delete it and create it again with `--cert`. `listener delete` asks (the target group stays).

Errors: AWS `ValidationError` is exit code 2 (exit code 1 for target registration and IP address type); resources in use, deletion protection, `InvalidConfigurationRequest` and quotas (`TooManyLoadBalancers`, `TooManyTargets`, ...) are exit code 1.

## Certificate Manager (ACM)

ACM certificates belong to one region of one account. CloudFront uses `us-east-1`; a load balancer uses its own region.

**Key types**: ACM lists only RSA certificates unless key types are named, so `list` and `get` take `--key-type` (repeatable or comma-separated; default `EC_secp384r1,EC_prime256v1,RSA_2048` from `defaults.aws.acm.default_key_types`, each profile with its own; the key algorithm `request` uses by default is always among them). Values: `RSA_1024`, `RSA_2048`, `RSA_3072`, `RSA_4096`, `EC_prime256v1`, `EC_secp384r1`, `EC_secp521r1`, `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`.

P-256 certificates that ACM issued have to go before 2027-03-15: see [Replace a P-256 certificate](#replace-a-p-256-certificate).

- `certificate list` reads the inventory of the profile's region; `--region <r>` asks AWS, in every enabled account of the login, `--region all` lists every cached region. Filters: `--status` (`PENDING_VALIDATION`, `ISSUED`, `INACTIVE`, `EXPIRED`, `VALIDATION_TIMED_OUT`, `REVOKED`, `FAILED`), `--domain` (the certificates whose primary name is the domain or its wildcard; several certificates of one domain are all listed). `--key-type` and `--status` are repeatable or comma-separated.
- `certificate get <domain|arn>` — a domain matches certificates whose primary name is the domain or its wildcard (other names are not matched); the inventory of every region of every selected account says where they are (it is synced once when it does not know the domain). They must all be in one account and region: otherwise a terminal asks which, and elsewhere it is exit code 5 (pass `--profile`, `--region` or the ARN). Of several, the best is shown: `ISSUED` before `PENDING_VALIDATION`, then the later expiry, then the newer one, with expired, failed and revoked ones last; `list --domain` shows them all. `--region` asks that region of every account of every profile (or of `--profile`) directly. An ARN is read in its own region (another `--region` is exit code 2). On a terminal, without an argument, the certificate is chosen from those of the inventory. `--validation-records` adds the DNS validation records; they are always shown for `PENDING_VALIDATION`, with the hours left of ACM's 72-hour window and the `dns ensure` command to write them. A certificate that is not validated within 72 hours becomes `VALIDATION_TIMED_OUT`. An ARN whose account several profiles log in to is read through the first of them by name, named in a note; `--profile` picks another.
- `certificate request <domain>` requests a DNS-validated public certificate:

  ```sh
  polyctl aws acm certificate request example.com --region us-east-1
  ```

  - Default `*.<domain>` plus `<domain>` (`--wildcard`, `defaults.aws.acm.wildcard`); `--wildcard=false` requests `<domain>` alone. `--san` adds names (10 per certificate by default).
  - `--key-algorithm` (default `defaults.aws.acm.default_key_algorithm`, built-in `EC_secp384r1`; one of the key types above). It is always sent, since ACM would pick `RSA_2048` otherwise.
  - An equivalent certificate (below) is looked for in every profile, each with its own defaults, and reused in the profile and account that hold it; a new one is requested in the account of `--profile`, of the only profile with an AWS account, or of the profile chosen as for any create, and in `--region` (or the profile's region). On a terminal a missing `<domain>` is chosen from the domains of the inventory, or typed. `--tag key=value` adds tags to those of `defaults.aws.tags`.
  - An existing certificate with the same names and key algorithm (pending or issued) is reused (`unchanged`); it never creates duplicates. A certificate of the domain with other names or another key algorithm does not count (a note names it). A failed, revoked or deleted certificate is not reused: a new run requests a new one. Each run sends a fresh idempotency token, so a retry inside the run returns the same certificate.
  - Waits for the validation records (2 second polls, `--timeout 5m`; `--no-wait` reads the certificate once) and prints the `polyctl dns ensure <domain> --record <name>:CNAME:<value>:300:false` command that writes them. **`request` does not write DNS** and does not wait for issuance. Keep the records while the certificate is in use: ACM renews through them. On Cloudflare they must not be proxied. The certificate is kept when the wait fails: read the records later with `certificate get <arn> --validation-records`. With `-o json` the records are in `validation_records`:

    ```sh
    polyctl aws acm certificate request example.com --region us-east-1 -o json \
      | jq -r '.validation_records[] | "\(.name):CNAME:\(.value):300"'
    ```
  - Names ACM refuses (such as under `example.com`) fail with the reason (exit code 1), also when the certificate failed after its records were published. EMAIL validation is not supported.
- `certificate import <domain>` imports the certificate of the root domain of `<domain>` from the local store (see [Certificates](../commands.md#certificates)), `--staging` from the staging store, or from `--cert-file` (the leaf, or the leaf followed by its chain), `--key-file` (unencrypted; it must belong to the leaf) and `--chain-file`. On a terminal a missing `<domain>` is chosen from the unexpired certificates of the local store, or typed when `--cert-file` is given. An imported certificate of the same domain in the region is **re-imported in place, keeping its ARN**, so load balancers and CloudFront need no change; it is looked for in every profile, and only a new import asks for a profile. The tags of a re-imported certificate stay. `--arn` names the target (its region is used); `--new` imports a new certificate (tagged `polyctl:domain=<domain>`, with the tags of `defaults.aws.tags` and `--tag`), as happens when the domain has no imported certificate in the region. A different key algorithm, an expired certificate or an Amazon-issued target is exit code 1. The same serial number is `unchanged`; with several imported certificates of the domain, one that holds the serial number already is the target (`unchanged`), otherwise they are exit code 5 (a terminal asks which).
- `certificate delete <domain|arn>` deletes one certificate of any key type, after a confirmation.
  - A domain is matched as in `get`, but with every key type unless `--key-type` narrows it, and the best of several is never taken: a terminal lists them, and scripts get exit code 5 (pass the ARN, or `--key-type` when the key types differ). The certificates of the accounts in question are synced first, so one requested since the last sync counts in whatever region it is; an account that cannot be synced is a warning. `ML_DSA` certificates are not in the inventory: name them by ARN, or with `--region` and `--key-type`. With an ARN whose certificate has another key algorithm, `--key-type` is exit code 2, and without an argument it narrows the list of the terminal.
  - A certificate that is in use is not deleted: exit code 1, with the resources ACM lists as using it (`in_use_by` of `certificate get`) and the command that gives each CloudFront distribution (`cloudfront distribution update`) and load balancer (`elbv2 listener update`) another certificate. ACM may list a distribution for some more minutes after it was deleted or took another certificate. Each listed distribution is asked (`cloudfront:GetDistribution`): when none uses the certificate any more the message says so, and all it takes is to run the delete again later.
  - DNS stays as it is. ACM makes one validation record per domain name and account, so every certificate of the account with that name, in any region, is renewed through the same one. When no other certificate needs the record, it is named with its `polyctl dns delete` command. A certificate that expired or failed does not count. The certificates of the account are synced for this. When they cannot be, or the account is a disabled one, no record is named and a note says why.

### Replace a P-256 certificate

ACM signs an `EC_prime256v1` certificate with P-256 CAs, and Chrome [blocks every chain with a P-256 CA](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) from 2027-03-15, whenever the certificate was issued. ACM cannot change the key algorithm of a certificate, so a new one takes its place:

```sh
# 1. the certificates it concerns: those of type AMAZON_ISSUED, and what uses each (IN USE BY)
polyctl aws acm certificate list --region all --key-type EC_prime256v1
polyctl aws acm certificate get <old-arn>

# 2. a new one in the region of the old one; EC_secp384r1 is the default
polyctl aws acm certificate request example.com --region us-east-1

# 3. once it is ISSUED, give it to each distribution, and wait until that is deployed
polyctl aws acm certificate list --region us-east-1 --domain example.com
polyctl aws cloudfront distribution update www.example.com --certificate <new-arn> --wait

# 4. delete the old one
polyctl aws acm certificate delete <old-arn>
```

- **Names**: `request example.com` covers `*.example.com` and `example.com`. Give a certificate with other names the same ones (`SANS` of `certificate get`) with `--wildcard=false` and `--san`.
- **Validation**: ACM gives a domain name the same validation record in every certificate of an account. While the record of the old certificate is in DNS, the new one is validated without a DNS change; otherwise run the `polyctl dns ensure` command that `request` prints. `certificate delete` does not name a record the new certificate renews through.
- **Load balancers**: give each `TLS` / `HTTPS` listener the new certificate with `polyctl aws elbv2 listener update <lb>:<port> --cert <new-arn>`. It replaces the default certificate, without an interruption; certificates added to the listener for SNI by other tools stay.
- **Imported certificates** depend on the CA that signed them: Let's Encrypt signs with P-384 and RSA CAs, so its P-256 certificates are not affected.

## RDS database instances

`create` supports MySQL only (`--engine mysql`, the default; other engines: exit code 7). The other commands work for any engine except Aurora (exit code 7). Instances are named by identifier or endpoint DNS name (an identifier cannot hold a dot) and found across accounts and regions: the inventory, which holds the instances of every enabled region, tells which account and region hold one, and is synced once when it does not know it. Several matches are asked about on a terminal and exit code 5 otherwise (pass `--profile` and/or `--region`). With `--region`, an identifier is asked of the profile's account in that region directly.

- `list` reads the inventory of the profile's region (`--region <r>` or `all`), `--refresh` reads AWS again and `--offline` reads only the inventory; filters `--state` (the RDS status as it is: `available`, `stopped`, `creating`, ...), `--class`, `--name` (glob).
- `get` reads the instance live; with `--offline` the inventory's copy is shown.

**create `<id>`**

```sh
printf '%s\n' "$PW" | polyctl aws rds instance create db-test-01 --size 20 --az eu-west-1a --password-stdin
RDS_PW=... polyctl aws rds instance create db-test-01 --size 50 --az eu-west-1a --password-env RDS_PW --class db.t3.medium
```

- Required: `--size <GB>`, `--az` (use the zone of the instances that use the database: cross-zone traffic costs money), and the master password from `--password-file <path>` (a file with one line), `--password-stdin` or `--password-env <VAR>` (at least 8 characters; never taken as an argument, never printed or stored).
- Identifier: starts with a letter, ASCII letters, digits and hyphens, at most 63 characters.
- Version: `--engine-version`, or `latest` (default) = newest of `--major` (default `8.4` or `defaults.aws.rds.default_major`), compared number by number; a plain version wins over an `-rds.<date>` build of the same version. MySQL 5.7 and 8.0 are past the standard support of RDS: a note says so, as AWS bills Extended Support for them by the vCPU-hour.
- Region: `--region`, else `defaults.aws.region`, else the region of `--az` (`eu-west-1a` is of `eu-west-1`); the login's region is not used. Without any, a terminal asks for it among the enabled regions (the region most of the profile's databases are in preselected), and the non-interactive flow is exit code 2.
- On a terminal a missing `<id>`, `--size` and `--az` are asked for (the zones that offer the class with the storage type), and without a password flag the password is typed twice, hidden.
- Defaults: `--class` (`defaults.aws.rds.default_class`, else `db.m5.large`), `--master-user admin`, `--storage-type` (`defaults.aws.rds.default_storage_type`, else `gp3`; minimum 5 GB for gp2/standard, 20 GB for gp3, 100 GB for io1/io2), `--max-size 1000` (autoscaling limit; 0 turns it off), `--subnet-group`, `--security-group`, `--parameter-group` (from `defaults.aws.rds.subnet_group`, `security_group_ids`, `parameter_group`; without them AWS uses the default VPC), `--backup-retention 7`, `--backup-window 03:00-04:00`, `--maintenance-window sun:04:00-sun:05:00` (UTC), not public unless `--public`.
- Tags: `Name=<id>`, `defaults.aws.tags`, `defaults.aws.rds.default_tags`, `--tag`.
- An existing identifier is exit code 1. Waits until available (30 second polls, `--timeout 30m`, `--no-wait` returns at once; about 7 minutes for a small instance) and prints `RDS_ENDPOINT=` and `RDS_PORT=` lines, or `{"id", "endpoint", "port", "engine_version", "status"}` with `-o json`. A failed wait keeps the instance.

**start / stop** — work on `available` / `stopped` instances; one already there (or on its way) is `unchanged`, and any other status is exit code 1. `--wait` waits until the instance is there (15 second polls, `--timeout 30m`). `stop` takes no snapshot. AWS cannot stop read replicas, instances with replicas, or SQL Server Multi-AZ.

**AWS restarts a stopped instance after 7 days.** Keep instances stopped with a daily `ensure`:

```sh
0 3 * * * polyctl aws rds instance ensure db-test-01 db-test-02 --state stopped >>/var/log/polyctl-rds.log 2>&1
```

`ensure <id>... --state stopped|running` (`available` is an alias of `running`) waits for instances in transition, then stops or starts them, and waits until the state is reached (`--no-wait` returns once the request is sent; `--timeout 30m` bounds each wait). On a terminal a missing `--state` and missing instances are chosen from lists. Instances being created, deleted or broken are `skipped` and count as failures. All instances are handled even when one fails (`--continue-on-error=false` stops at the first). Exit code 0 when all are as asked, 4 when every failure is a missing instance, 1 otherwise; failures are sent to `hooks.on_failure` as `aws.rds.instance.ensure.failed`.

**resize `--class <c>`** applies at once: **the instance restarts** (a few minutes of downtime; a failover for Multi-AZ). The same class is `unchanged`. An instance that is not available is waited for first; a stopped one is exit code 1. Waits until the new class is in place and the instance is available again (15 second polls, `--timeout 60m`; `--no-wait` returns at once). AWS checks that the class fits the engine and the storage. On a terminal, without `--class`, the new class is chosen from the x86 classes of a current generation that the engine offers in the instance's zone. `resize` asks no confirmation.

**delete** — takes a final snapshot first, named `<id>-final-snapshot` or as `--final-snapshot <name>` says; `--skip-final-snapshot` takes none (data gone for good). An existing snapshot name is exit code 1. Automated backups are deleted with the instance. Asks `Delete RDS instance <id>? (y/N)`. Deletion protection is switched off first unless `--keep-protection` (then exit code 1). An instance that is being deleted already is `unchanged`. `--wait` waits until gone (30 second polls, `--timeout 60m`).

Errors: `DBInstanceNotFound` is not found (exit code 4, or 0 for `get`); other RDS errors are exit code 1 with the AWS code, message and a hint (for example a zone missing from the subnet group, or `InsufficientDBInstanceCapacity`).

## CloudFront

CloudFront is global: its commands have no `--region`, and one call lists every distribution of an account.

**Naming a distribution**: `<name>` is one of its aliases (`www.example.com`), its CloudFront domain (`d111111abcdef8.cloudfront.net`), its id or its ARN, compared without case. A wildcard alias is named as it is written (`'*.example.com'`); a name that it only covers does not match. The inventory tells which account holds the distribution, and every selected account is listed again when it does not know the name, so a distribution made or renamed a moment ago needs no `--refresh`. An ARN names its account. On a terminal a missing `<name>` is chosen from the list. One account reached through two profiles is an ambiguity (exit code 5): pass `--profile`.

- `distribution list` shows the aliases (the first one, and how many more), the CloudFront domain, the state (`enabled`, `disabled`), the status, the host of the origin of the default behavior and the id, from the inventory while it is fresh (`distribution`, 1 hour). `InProgress` means CloudFront is still bringing a change to its edge locations; `--refresh` reads the status again. `-o json` has the full list of `aliases` and `origins`, `certificate_arn`, `price_class`, `web_acl`, `comment` and `last_modified`.
- `distribution get <name>` reads the distribution from AWS: origins (protocol, host, path, origin access control), the cache behaviors in the order CloudFront matches them, with the default one last, certificate and minimum TLS version, price class, HTTP versions, WAF web ACL, standard logging (legacy), default root object, comment. Cache policies, origin request policies and origin access controls are shown by name, and by id with a warning when the credentials cannot list them; a response headers policy is shown by id. A behavior without a cache policy has the legacy cache settings. In `-o json` each behavior has both `cache_policy` and `cache_policy_id`, `origin_request_policy` and `origin_request_policy_id`.
- `--offline` shows the inventory's copy. A list of distributions tells neither the default root object nor the logging: they are `null` in JSON unless a `get` read the distribution after the last sync.

**Settings** of `distribution create` and `distribution update`:

| Flag | Values |
| --- | --- |
| `--origin` | a host; the name or ARN of an internet-facing load balancer, which stands for its DNS name; or the endpoint of an S3 bucket, `<bucket>.s3.<region>.amazonaws.com`. An internal load balancer and a VPC origin are exit code 7. The website endpoint of a bucket is a custom origin, reached over HTTP |
| `--origin-protocol` | `https-only` (the default of a new custom origin), `http-only` (that of a website endpoint, and of a load balancer that listens on port 80 and not on 443), `match-viewer`. `update --origin` keeps the protocol the origin has, unless the new one speaks only the other (a website endpoint, or a load balancer that listens on one of the two ports): then it changes too |
| `--origin-path` | a path put before that of every request, such as `/app`; `""` removes it |
| `--certificate` | an issued ACM certificate of `us-east-1` in the distribution's account, by domain or ARN. It must cover every alias, with the name itself or a wildcard of the same level |
| `--min-tls` | the CloudFront security policy, `TLSv1.2_2021` when the distribution gets its first certificate of its own. Without one CloudFront fixes it at `TLSv1` |
| `--cache-policy`, `--origin-request-policy` | a policy of the default cache behavior, by name or id. A managed one is found without its `Managed-` prefix. `--origin-request-policy none` removes it |
| `--viewer-protocol` | `redirect-to-https`, `https-only` or `allow-all`, for the default cache behavior |
| `--price-class` | `all`, `200` or `100` |
| `--default-root-object` | an object such as `index.html`; `""` removes it |

**Certificate choice**: when aliases need a certificate and `--certificate` names none, or a domain several certificates have, polyctl takes an issued one that covers every alias: P-384 first, then RSA, then P-256. Chrome blocks Amazon-issued P-256 certificates from 2027-03-15, so one of these comes last and is taken with a warning ([Replace a P-256 certificate](#replace-a-p-256-certificate)). With no certificate that fits, the command fails and prints the `acm certificate request` command for one.

**S3 origin**: polyctl creates an origin access control named `polyctl-<bucket>-oac`, or uses the one there is, so CloudFront signs its requests and the bucket stays private. polyctl does not manage S3: it prints the statement the bucket policy needs, at a `create` and whenever an `update` points an origin at another bucket. An origin that still has an origin access identity keeps it, and the statement names that identity. The origin access control of another origin CloudFront signs its requests to (a Lambda function URL) stays when `update --origin` names one of the same kind, and is taken off for any other host.

- `distribution create --origin <host>` creates a distribution with one origin and waits until it is deployed (`--no-wait` returns at once, `--timeout` defaults to 30m). It prints a `polyctl dns ensure` command for each alias, and for an S3 origin the bucket policy statement; `-o json` has them as `dns_commands` and `bucket_policy_statement`, beside `distribution`. At the apex of a zone whose platform takes no CNAME there, it prints what to do instead. What you do not set depends on the origin:

  | | Host or load balancer | API Gateway or Lambda function URL | S3 bucket, or its website endpoint |
  | --- | --- | --- | --- |
  | Cache policy | `CachingDisabled` | `CachingDisabled` | `CachingOptimized` |
  | Origin request policy | `AllViewer` | `AllViewerExceptHostHeader` | none |
  | Methods | all | all | `GET`, `HEAD`, `OPTIONS` |

  Always: `redirect-to-https`, price class `all`, compression, IPv6, HTTP/2 and HTTP/3, SNI. The distribution is tagged `polyctl:managed=true`, with `--tag` and the profile's default tags.
- The same `create` run again finds the distribution by an alias, or by the caller reference polyctl derives from the command, and reports it `unchanged`. `--tag`s it lacks are added to it. One with other settings (its origin, an alias or a flag given changed since) is an error that names the `update` command, never a second distribution; a `--comment` of its own makes another one for the same origin. The account is that of a `--certificate` ARN, else it is chosen as for [every new resource](../interactive.md#platform-commands).
- `distribution update <name>` reads the configuration, changes what the flags name and writes it back, so every other setting stays, also one polyctl does not show. When somebody else changed the distribution in between, it is read again and the change is made on top of theirs. Settings that are right already are reported `unchanged`, and with nothing to change nothing is written. `--alias` replaces the aliases; `--add-alias` and `--remove-alias` change them. A certificate that covers the new aliases is kept. The origin flags change the only origin; with several, `--origin-id` says which (a terminal asks, scripts get exit code 5). On a terminal without flags polyctl asks what to change.
- `distribution enable <name>` and `distribution disable <name>` turn it on and off; `disable` is confirmed.
- `update`, `enable` and `disable` return once CloudFront has the change; `--wait` waits until it is at every edge location (`--timeout`, default 30m).
- `distribution delete <name>` does the whole sequence after one confirmation: it disables an enabled distribution, waits until that is deployed and deletes it, with a row of the change report for each step. Interrupted or out of time, it goes on where it stopped when it is run again. `--no-wait` disables the distribution and returns, with the deletion `skipped`; run it again later. A distribution somebody enables again meanwhile is not deleted.
- CloudFront never deletes some distributions, so `delete` refuses them before it disables anything (exit code 1): a multi-tenant distribution that still has distribution tenants, and one on a [flat-rate pricing plan](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/flat-rate-pricing-plan.html), which has to be cancelled first (a paid plan then runs until its billing cycle ends). When the credentials cannot list the plans, a note says so and the command goes on. When CloudFront refuses the deletion after all, the distribution is left disabled, and the message names the `enable` command.
- `delete` leaves DNS records and the certificate alone and prints what is left: each DNS record of the local inventory, on any platform, that still points at the distribution's domain, with its `polyctl dns delete` command (the one of the platform, with the id of the zone, when the login has several zones of that name), and the ACM certificate with its `polyctl aws acm certificate delete` command when nothing else uses it. An alias for which the inventory has no up-to-date records is named too, with the `polyctl dns list <alias> --refresh` that looks and the `polyctl dns delete` for a CNAME it finds. The whole sequence: [Retire a distribution](#retire-a-distribution).

**policy list** shows the cache policies and the origin request policies, read from AWS every time (exit code 6 with `--offline`): the custom ones of every enabled account, then the managed ones (`Managed-CachingOptimized`, `Managed-AllViewer`, ...), which are the same in every account and listed once per profile. `--type cache|origin-request` keeps one kind. `-o json` has `managed` and, for a cache policy, `min_ttl`, `default_ttl` and `max_ttl` in seconds; `account_id` is that of a custom policy.

**invalidation list `<name>`** shows the invalidations of one distribution, the newest first: id, status (`InProgress`, then `Completed`) and time. `invalidation get <name> <invalidation-id>` also shows the paths; on a terminal a missing id is chosen from the list. Both read AWS every time (exit code 6 with `--offline`).

**invalidation create `<name> <path>...`** makes the edge locations drop what they cached for the paths, and waits until it is `Completed` (`--no-wait` returns at once, `--timeout` defaults to 10m). A path is that of the URL and case-sensitive; a missing leading `/` is added and characters a URL cannot hold are percent-encoded. A `*` stands for anything only at the end (`'/images/*'`, `'/*'`); elsewhere CloudFront takes it as the character, and polyctl says so. A path with `~`, which CloudFront cannot invalidate, is exit code 2. Every run makes a new invalidation. On a terminal missing paths are asked for.

### Retire a distribution

```sh
# the zones and records polyctl checks for what still points at the distribution
polyctl sync --type zone,dns_record

# the steps, the DNS records and the certificate it would leave behind; changes nothing
polyctl aws cloudfront distribution delete www.example.com --dry-run

# DNS first: point the name somewhere else
polyctl dns ensure example.com www CNAME new-host.example.net
# or delete the record, with the command the dry run printed
polyctl dns delete example.com www.example.com CNAME d111111abcdef8.cloudfront.net

# disable, wait until that is deployed, delete; run it again when it was interrupted
polyctl aws cloudfront distribution delete www.example.com

# the certificate, when the command said nothing else uses it
polyctl aws acm certificate delete <arn>
```

`certificate delete` then names the validation record in DNS when no other certificate needs it, with its `polyctl dns delete` command. An S3 bucket and its policy stay, and so does the origin access control `polyctl-<bucket>-oac`, which the next distribution of that bucket uses again.
