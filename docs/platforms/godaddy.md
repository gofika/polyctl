# GoDaddy

Commands of `polyctl godaddy`: registered domains and the DNS records GoDaddy hosts for them.

Profile selection: `--profile` (must have a GoDaddy account, else exit code 3) > the only profile that has one > [the rule of profiles](../accounts.md#profiles): a list covers every profile, a command on something that exists goes to the profile holding it, and a create asks or exits 5. Inventory types: `domain`, `zone`, `dns_record`.

## Commands

```text
godaddy whoami                    # verified by listing one domain: method, environment
godaddy domain list [--status ACTIVE,EXPIRED]   godaddy domain get <domain>
godaddy domain ns get <domain>    godaddy domain ns set <domain> <nameserver>...
godaddy domain lock <domain>      godaddy domain unlock <domain>
godaddy domain autorenew <domain> on|off
godaddy domain check <name>...    # availability and price
godaddy dns list <domain> [--type] [--name]
godaddy dns add <domain> <name> <type> <value> [--ttl 600] [--priority <n>]        # one more record; the others stay
godaddy dns upsert <domain> <name> <type> <value>... [--ttl 600] [--priority <n>]   # sets the whole name+type set
godaddy dns delete <domain> (<name> [<type> [<value>]] | --id <zone|TYPE|name|value>) [--yes]
```

- `whoami` needs the network (exit code 6 with `--offline`); credentials that no longer work exit with code 3.
- List commands honour `--refresh` / `--offline`; writes always go to GoDaddy.

## DNS records

GoDaddy has no record ids: records are addressed by type and name.

Only domains GoDaddy serves DNS for are indexed as zones: a domain whose nameservers are not GoDaddy's (`*.domaincontrol.com`; a domain with no nameservers listed keeps GoDaddy's defaults), or whose status is cancelled, expired or transferred out, is left out of the zone and record sync, so the neutral `dns` commands do not route to it. `godaddy dns` still reaches it when named.

- `add` appends one record to the name+type set; the others stay.
- `upsert` creates the set or replaces all of it with the values given (each `<value>` is one record), like `record upsert` on Route 53 and Cloud DNS. The command that sets the former values again is printed (`to go back: ...`).
- `delete <domain> <name> [<type> [<value>]]` deletes the records of the name, as `namecom dns delete` and the neutral `dns delete` do: `<type>` and `<value>` narrow the selection and are needed only to tell records apart, and `--id` names one record exactly (it cannot be combined with a positional record, exit code 2). One match is deleted at once. Several are listed with their ids and a note on how to delete one of them only (`<value>` or `--id`), and confirmed (`--yes` in the non-interactive flow; see [Confirmations](../interactive.md#confirmations)). Nothing that matches is exit code 4 and asks nothing.
- A name with records of several types is not deleted as a whole: a terminal lists its records to tick, and the non-interactive flow names the types and exits with code 5, also with `--yes`. The NS and SOA records of the apex are not meant by `@` alone.
- `<name>` is relative to the domain (`www`, `a.b`), `@` for the apex, or a full name inside the domain. `<type>` is case-insensitive. A value is one argument: quote one that contains spaces, and put `--` before one that starts with `-`.
- A wrong number of record arguments is exit code 2, and the message shows the usage (`usage: polyctl godaddy dns add <domain> <name> <type> <value>`). On a terminal, what is left out is asked in the order domain, name, type, value: the record may stop after the domain, the name or the type. The name is chosen from the names the domain already has, `@` for the apex, or typed in (it is never taken to be the apex without asking); the type from the types the platform writes, the one the name already has preselected. `upsert` shows the current records of the set, proposes the first value and asks for values until one is left empty. `delete` with only `<domain>` lists the records of the domain to tick.
- Former form (0.5.x): `add` and `upsert` still read the record from `--name`, `--type` and `--value` (repeated on `upsert`), `delete` from `--name` and `--type` (without `--name`, the apex; on a terminal `add` and `upsert` ask for the name instead; `--type` is optional as `<type>` is, and both cannot stand beside `--id`). These flags are no longer listed in the help. A positional record together with one of them is exit code 2.
- `--ttl` in seconds, minimum 600; `0` (default) uses GoDaddy's default.
- `--priority` is the priority of an MX record. An SRV value (`10 5 5060 sip.example.com`) is split into the priority, weight and port fields GoDaddy keeps apart and the target; its name needs the `_service._proto` labels (`_sip._tcp`, `_sip._tcp.www`). The types GoDaddy writes and their value forms: [Record types](../commands.md#record-types).

The record id is synthetic, `zone|TYPE|name|value` with each part percent-encoded, so the neutral `dns` commands and `godaddy dns delete --id` can target one record. The zone keeps the ids of the same record in two domains apart (GoDaddy gives every domain the same apex NS records); an id of another domain than the one named finds no record in it (exit code 4), with `godaddy dns delete --id` and with the neutral `dns delete --id`. MX ids add the priority (`example.com|MX|@|mail.example.com|10`) and SRV ids add service, protocol, port, weight and priority (`example.com|SRV|@|sip.example.com|_sip|_udp|5060|0|0`): GoDaddy keeps every SRV record of an owner in one set, and these fields tell apart records with the same target.

An id without the MX or SRV fields, and the `TYPE|name|value` id older polyctl versions printed, still work while they name one record; when one matches several it is exit code 5 and the error lists the ids to use instead. The first run of this version drops the GoDaddy records cached under the older ids; they are fetched again on their next use.

```sh
polyctl godaddy dns add example.com @ TXT "v=spf1 include:_spf.example.net ~all"
polyctl godaddy dns upsert example.com www A 203.0.113.10 203.0.113.11
polyctl godaddy dns delete example.com www A --yes
polyctl godaddy dns delete example.com www A 203.0.113.10
polyctl godaddy dns delete example.com --id 'example.com|TXT|@|v=spf1%20include:_spf.example.com%20~all'
```

## Login and permissions

A Personal Access Token created at <https://developer.godaddy.com/personal-access-token>:

```sh
polyctl auth login godaddy --profile acme
printf '%s\n' "$GODADDY_TOKEN" | polyctl auth login godaddy --profile acme --set token=-   # scripts
polyctl auth login godaddy --profile acme-ote --set token=... --set env=ote                # OTE test environment
polyctl auth login godaddy --profile legacy --set api_key=... --set api_secret=-           # legacy key pair (deprecated by GoDaddy)
```

- On a terminal, without `--set method`, `token` or the key pair, the login asks whether to enter a Personal Access Token (preselected at a first login) or an API key and its secret; a re-login preselects the method of the account.
- For production API access GoDaddy requires the account to hold at least one domain or be on a plan that grants API access; paid operations need a billing method on file. Otherwise requests fail with `403 ACCESS_DENIED`, reported as exit code 3: use an OTE credential (`--set env=ote`, `api.ote-godaddy.com`) for development.

More in [Accounts](../accounts.md#godaddy).
