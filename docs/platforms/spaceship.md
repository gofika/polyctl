# Spaceship

Commands of `polyctl spaceship`: domains registered at [Spaceship](https://www.spaceship.com) and the DNS records it hosts for them.

Profile selection: `--profile` (must have a Spaceship account, else exit code 3) > the only profile that has one > [the rule of profiles](../accounts.md#profiles): a list covers every profile, a command on something that exists goes to the profile holding it, and a create asks or exits 5. Inventory types: `domain`, `zone`, `dns_record`.

## Commands

```text
spaceship whoami                  # verified by listing one domain: start of the key, number of domains
spaceship domain list [--status grace1,grace2]   spaceship domain get <domain>
spaceship domain ns get <domain>  spaceship domain ns set <domain> <nameserver>...
spaceship domain lock <domain>    spaceship domain unlock <domain>
spaceship domain autorenew <domain> on|off
spaceship domain check <name>...  # availability, price of the registration and of a renewal
spaceship dns list <domain> [--type] [--name]
spaceship dns add <domain> <name> <type> <value> [--ttl 3600] [--priority <n>]        # one more record; the others stay
spaceship dns upsert <domain> <name> <type> <value>... [--ttl 3600] [--priority <n>]   # sets the whole name+type set
spaceship dns delete <domain> (<name> [<type> [<value>]] | --id <zone|TYPE|name|value>) [--yes]
```

- `whoami` needs the network (exit code 6 with `--offline`); credentials that no longer work exit with code 3.
- List commands honour `--refresh` / `--offline`; writes always go to Spaceship.
- `domain list` and `domain get` show the lifecycle status of a domain:

  | Status | The domain |
  | --- | --- |
  | `creating` | is being registered; the registry has not processed it yet |
  | `registered` | is registered |
  | `grace1` | has expired and is still fully manageable |
  | `grace2` | has expired and is parked; little of it can be changed |
  | `redemption` | has expired and may not be recoverable; restoring it can cost an additional fee |

- `domain ns set` takes 2 to 12 nameservers; another number is exit code 2 before any request, also with `--dry-run`. `launch1.spaceship.net` and `launch2.spaceship.net` are Spaceship's own: given together, they bring the DNS of the domain back to Spaceship.
- `domain check` says for each name whether it can be registered, and why not when it cannot (`REASON`). A name that can comes with the price of the registration and of a renewal for the shortest period in years, in US dollars, with the regular price when the one given is a promotion. `-o json` has them in `register` and `renew` (`price`, `regular_price`, `currency`, `period`), and the answer of Spaceship in `result` (`available`, `taken`, `invalidDomainName`, `tldNotSupported`, `unexpectedError`). When the prices cannot be read, a warning says why and the answer comes without them.
- Registering, renewing, restoring and transferring a domain, its authorization code, its contacts and its WHOIS privacy stay with [spaceship.com](https://www.spaceship.com).

## DNS records

Only domains Spaceship serves DNS for are indexed as zones: a domain without one of Spaceship's nameservers, or whose status is `creating`, `grace2` or `redemption`, is left out of the zone and record sync, so the neutral `dns` commands do not route to it. `spaceship dns` still reaches it when named.

- `add` appends one record; the others of the name stay. A record with the same name, type and value as one the zone has is refused: use `upsert` to change its TTL.
- `upsert` creates the set of `<name>` and `<type>` or replaces all of it with the values given (each `<value>` is one record). A record that has one of the values already stays as it is, with its TTL unless `--ttl` is given. The new records are written before the others are deleted. A CNAME or ALIAS, of which a name has only one, is deleted first, and written back when Spaceship refuses the new one. The command that sets the former values again is printed (`to go back: ...`).
- `delete <domain> <name> [<type> [<value>]]` deletes the records of the name, as the neutral `dns delete` does: `<type>` and `<value>` narrow the selection and are needed only to tell records apart, and `--id` names one record exactly (it cannot be combined with a positional record, exit code 2). One match is deleted at once. Several are listed with their ids and confirmed (`--yes` in scripts; see [Confirmations](../interactive.md#confirmations)). Nothing that matches is exit code 4.
- `<name>`, `<type>` and `<value>`, and what a terminal asks for when they are left out, are as for the neutral commands: [DNS](../commands.md#dns).
- `--ttl` is 60 to 3600 seconds; another number is exit code 2. `0` or no `--ttl` gives a new record 3600, the longest Spaceship takes.
- `--priority` is the priority of an MX record, when it is not in front of the value.

Spaceship writes `A`, `AAAA`, `CNAME`, `ALIAS`, `MX`, `NS`, `TXT`, `SRV`, `CAA`, `PTR`, `HTTPS`, `SVCB` and `TLSA` records (value forms: [Record types](../commands.md#record-types)). What it does not take is refused before any request (exit code 2), also by a `--dry-run`:

| Type | On Spaceship |
| --- | --- |
| `CNAME` | is taken at the zone apex too, beside its NS records |
| `ALIAS` | not at the zone apex, where Spaceship stores it as a CNAME: write a CNAME |
| `NS` | not at the zone apex: those are the nameservers of the domain (`domain ns set`) |
| `SRV` | the name has the form `_service._proto[.owner]`; a port from 1, no target `.` |
| `TLSA` | the name has the form `_port._proto[.owner]` (`_443._tcp`, `*._tcp`); at least 64 hex digits |
| `MX` | no mail host `.` |
| `AAAA` | no IPv4-mapped address |
| `CAA` | flags 0 or 128; tags `issue`, `issuewild` and `iodef`; a value of 1 to 256 printable ASCII characters |
| `TXT` | not white space alone |

**Records of other Spaceship services.** A zone also lists the records Spaceship keeps for something set up there: a product such as a URL redirect, personal nameservers, the MXE mail service, dynamic DNS. Its API lists them and changes none. `-o json` has their group in `meta.group` (`product`, `personalNs`, `mxe`, `dynamicDns`). `dns delete` and `spaceship dns upsert` refuse to touch them (exit code 7), `dns ensure` stops before anything is written (exit code 1), and `dns delete --all` skips them. Change them on [spaceship.com](https://www.spaceship.com), where they were set up.

Spaceship has no record ids. polyctl makes one of what tells a record apart, `zone|TYPE|name|value`, each part percent-encoded, so that `dns delete --id` can name one record. An MX id ends with the priority (`example.com|MX|@|mail.example.com|10`), the id of another type with several fields has each of them as a part, and the id of a record of another service ends with its group (`|group=product`). An id of another domain than the one named finds no record in it (exit code 4).

```sh
polyctl spaceship dns add example.com @ TXT "v=spf1 include:_spf.example.net ~all"
polyctl spaceship dns upsert example.com www A 203.0.113.10 203.0.113.11
polyctl spaceship dns delete example.com www A --yes
polyctl spaceship dns delete example.com www A 203.0.113.10
polyctl spaceship dns delete example.com --id 'example.com|MX|@|mail.example.com|10'
```

## Login and permissions

An API key and its secret, created at <https://www.spaceship.com/application/api-manager/>:

```sh
polyctl auth login spaceship --profile acme
printf '%s\n' "$SPACESHIP_API_SECRET" | polyctl auth login spaceship --profile acme --set api_key="$SPACESHIP_API_KEY" --set api_secret=-   # scripts
```

An API key does what its scopes allow. A request it has no scope for is exit code 3, and the message names the scope.

| Scope | What polyctl does with it |
| --- | --- |
| `domains:read` | verifies the login, lists domains, checks names and prices |
| `domains:write` | `domain ns set`, `domain autorenew` |
| `domains:transfer` | `domain lock`, `domain unlock` |
| `dnsrecords:read` | lists the records of a zone; every record write reads them first |
| `dnsrecords:write` | adds, changes and deletes records |

Spaceship limits how often it is asked: each setting of a domain (nameservers, automatic renewal, transfer lock) can be written 5 times in 5 minutes, and the records of a domain 300 times. polyctl waits for the delay Spaceship announces, as [for the other registrars](../commands.md#record-types), and says so on stderr when that takes 5 seconds or more.

More in [Accounts](../accounts.md#spaceship).
