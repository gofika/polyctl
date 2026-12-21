# polyctl

You bought the domain at GoDaddy, its DNS is on Cloudflare, the server runs on AWS, and the next project has a whole other set of logins. `polyctl` is one CLI for all of those accounts. Give it a domain, an IP address or a server name, and it finds the account that holds it and does the work there.

```text
$ polyctl find 203.0.113.10
PLATFORM  PROFILE  TYPE           NAME      REGION/ZONE   INTERNAL    EXTERNAL      STATE    NETWORK
gcp       studio   instance       web-1     asia-east1-a  10.140.0.5  203.0.113.10  RUNNING  default
gcp       studio   load_balancer  fr-web-1  asia-east1    -           203.0.113.10  -        -
matched 2 resource(s) (local inventory, synced 4m ago)

$ polyctl dns ensure example.com api A 203.0.113.10
zone example.com via cf/acme, account Acme
RESOURCE          ACTION   DETAIL
dns-record/api/A  created  203.0.113.10 ttl=auto proxied=false
```

It works with AWS, Google Cloud, Alibaba Cloud, Cloudflare, name.com, GoDaddy and Spaceship.

## What it is for

| You want to | Command |
| --- | --- |
| know which account holds a domain | `polyctl domain which example.com` |
| know which server an IP address belongs to | `polyctl find 203.0.113.10` |
| see every domain you have | `polyctl domain list` |
| point a name somewhere else | `polyctl dns ensure example.com api A 203.0.113.10` |
| send a domain to other nameservers | `polyctl domain ns set example.com ns1.example.net ns2.example.net` |
| get a Let's Encrypt certificate, or renew it when it is due | `polyctl cert ensure example.com` |
| put that certificate on your load balancers and into ACM | `polyctl cert deploy example.com` |
| start a server and log in to it | `polyctl aws ec2 instance create web-1` (also `gcp compute`, `aliyun ecs`); it opens SSH or RDP to [your own IP address](docs/instances.md#opening-the-login-port) |

`dns`, `domain`, `cert` and `find` are the same on every platform. Firewalls, load balancers, disks, RDS, CloudFront, Cloudflare cache and redirect rules and the rest have commands under the platform they belong to (`polyctl aws`, `polyctl cf`, ...), with the names that platform uses.

A few things to know before you point it at production:

- Every command that changes DNS or a cloud resource takes `--dry-run`. Deleting a server or several records at once needs a confirmation; in a script it fails unless you pass `--yes`. [All confirmations](docs/interactive.md#confirmations)
- When two accounts hold the same domain, polyctl shows both and lets you choose. A script gets exit code 5. [Routing rules](docs/commands.md#routing-rules)
- Keys and tokens go into the keyring of your system, or a `0600` file when it has none. Requests go from your computer straight to the platforms.
- A profile holds the accounts of one project or customer. One login can cover many accounts: every Google Cloud project it sees, every Cloudflare account, every profile of your `~/.aws/config` or `~/.aliyun/config.json`. [Accounts and profiles](docs/accounts.md)
- What polyctl reads is kept in a local SQLite file, so lookups are quick, and `--offline` answers from it without a network. [Caching](docs/configuration.md#caching)
- Without a terminal it never prompts. It prints JSON or YAML when you ask for it and has an exit code for each kind of failure. That suits cron jobs, and AI agents that run commands. [Interactive and non-interactive use](docs/interactive.md)

It does not replace the official CLIs: IAM, Kubernetes and object storage are not covered. What you keep in Terraform should be changed in Terraform.

## Install

Prebuilt binaries for macOS, Linux and Windows (x86-64 and ARM64); no Go toolchain needed.

### Homebrew (macOS, Linux)

```sh
brew install --cask gofika/tap/polyctl
```

Installs bash, zsh and fish completions too. Upgrade with `brew upgrade --cask polyctl`.

### Scoop (Windows)

```powershell
scoop bucket add gofika https://github.com/gofika/scoop-bucket
scoop install polyctl
```

Upgrade with `scoop update polyctl`.

### Install script

```sh
# macOS, Linux: installs into ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/gofika/polyctl/main/install.sh | sh
```

```powershell
# Windows: installs into %LOCALAPPDATA%\polyctl\bin and adds it to your user PATH
irm https://raw.githubusercontent.com/gofika/polyctl/main/install.ps1 | iex
```

The scripts verify the SHA-256 checksum of the download. Run the same command again to upgrade.

| Variable | Effect |
| --- | --- |
| `POLYCTL_VERSION` | Install this version (for example `0.1.2`) instead of the latest release. |
| `POLYCTL_INSTALL_DIR` | Install the binary into this directory. |

```sh
curl -fsSL https://raw.githubusercontent.com/gofika/polyctl/main/install.sh | POLYCTL_VERSION=0.1.2 POLYCTL_INSTALL_DIR="$HOME/bin" sh
```

### Manual download

Download the archive for your platform from the [releases page](https://github.com/gofika/polyctl/releases), check it against `checksums.txt`, and put `polyctl` on your `PATH`.

### Build from source

Requires Go.

```sh
git clone https://github.com/gofika/polyctl.git
cd polyctl
make build        # writes bin/polyctl
```

### Shell completion

Homebrew installs completions, and release archives ship them under `completions/`. To generate them:

```sh
polyctl completion bash > /etc/bash_completion.d/polyctl        # or: source <(polyctl completion bash)
polyctl completion zsh > "${fpath[1]}/_polyctl"                 # then restart the shell
polyctl completion fish > ~/.config/fish/completions/polyctl.fish
polyctl completion powershell | Out-String | Invoke-Expression
```

Completion knows your profiles (`--profile`, `auth rename`), platform names (`auth login`, `auth logout`, `--platform`) and the indexed domains (the `<domain>` argument of `dns`, `domain` and `cert`). A bad setting (an unknown `POLYCTL_OUTPUT`, a broken `config.yaml`) does not break it: the script is still printed, and only the candidates read from the configuration are left out.

## Quick start

```sh
# 1. Log in (secrets go to the keyring). The first login creates the profile
#    "default"; later logins add their platform to it while it is the only one.
polyctl auth login cf
polyctl auth login namecom
polyctl auth login aws --create-key   # one AWS console sign-in, then an access key

#    A second project gets its own profile
polyctl auth login cf --profile acme
polyctl auth login godaddy --profile acme

# 2. Check the logins
polyctl auth status

#    A GCP account, Cloudflare login, AWS profile login or aliyun CLI login
#    covers every project / account it sees;
#    choose which ones are enabled from a list (ticked: synced and searched),
#    or name the ones to keep out of every sync
polyctl gcp project enable
polyctl cf account enable
polyctl aws account enable
polyctl aliyun account enable
polyctl gcp project disable acme-lab
polyctl cf account disable "Acme Lab"

# 3. Build the domain index (which account owns which domain / zone)
polyctl domain index

# 4. Platform-neutral commands route automatically
polyctl domain which example.com
polyctl dns list example.com
polyctl dns ensure example.com www A 203.0.113.10
polyctl dns ensure example.com mail MX "10 mx1.example.net" "20 mx2.example.net"   # the MX set of a name with no other records
polyctl dns ensure example.com www CNAME lb.example.net    # replaces the one record of www (asks first; --yes in scripts)
polyctl dns add example.com @ TXT "google-site-verification=abc"   # one more record beside those of the name
polyctl dns delete example.com old                         # <type> only when the name has records of several types
polyctl domain ns set example.com ns1.cloudflare.com ns2.cloudflare.com

#    When several accounts know the domain, say which one
polyctl dns list example.com --profile acme --platform cf

# 5. Or use one platform directly: a list covers every profile with an
#    account there, as one list whose rows carry their profile
polyctl aws ec2 instance list
polyctl cf zone list --profile acme
```

Status lines go to stderr and results to stdout, so `polyctl dns list example.com -o json | jq` works. Text shown on the terminal (tables, status lines, questions, errors) has its control characters escaped (`\x1b`, `\u009b`), so a name, tag, key comment or remote message cannot rewrite what you see; `-o json` and `-o yaml` keep the raw value.

## Documentation

| Page | Contents |
| --- | --- |
| [Configuration](docs/configuration.md) | Environment variables, global flags, `config.yaml`, credential storage, caching, output formats, dry runs, exit codes, security notes |
| [Accounts and profiles](docs/accounts.md) | Profiles, interactive profile management, login flows per platform, upgrading from 0.1.x |
| [Interactive and non-interactive use](docs/interactive.md) | Interactive and non-interactive flows, missing input, the list of confirmations |
| [Commands](docs/commands.md) | Platform-neutral commands (DNS, domains, certificates, `find`), routing rules, conventions of the platform commands |
| [Instance login](docs/instances.md) | Windows login credentials and SSH keys of Linux instances |
| [Cloudflare](docs/platforms/cf.md) | Cloudflare commands and token permissions |
| [name.com](docs/platforms/namecom.md) | name.com commands and API access |
| [GoDaddy](docs/platforms/godaddy.md) | GoDaddy commands and API access |
| [Spaceship](docs/platforms/spaceship.md) | Spaceship commands and API key scopes |
| [AWS](docs/platforms/aws.md) | AWS commands and IAM permissions |
| [GCP](docs/platforms/gcp.md) | Google Cloud commands and roles |
| [Alibaba Cloud](docs/platforms/aliyun.md) | Alibaba Cloud commands and RAM permissions |
| [FAQ](docs/faq.md) | Why an AWS console login expires, where its session duration is set, and the logins that do not expire (`--create-key`) |
| [Development](docs/development.md) | Project layout, inventory schema, local CI, releasing, roadmap |

## License

[MIT](LICENSE)
