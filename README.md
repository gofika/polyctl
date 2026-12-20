# polyctl

`polyctl` is one command-line tool for the accounts small teams juggle: cloud platforms (AWS, GCP, Alibaba Cloud), CDN/DNS (Cloudflare) and domain registrars (name.com, GoDaddy, Spaceship).

Platform-neutral commands (`dns`, `domain`, `cert`, `find`) find the account that owns a domain or address and route the call there; platform-specific commands (`cf`, `aws`, ...) expose each platform's native features. What polyctl learns about your accounts is cached in a local SQLite inventory, so reads are fast and work offline.

## Features

- Seven platforms: Cloudflare, name.com, GoDaddy, Spaceship, AWS, GCP, Alibaba Cloud.
- Profiles: one profile holds one account per platform a project uses; keep as many profiles as you have projects or customers. One GCP account covers every Google Cloud project its credentials see, one Cloudflare login every Cloudflare account, and one AWS login made with an AWS profile every AWS account the profiles of the shared AWS files (`~/.aws/config` and `~/.aws/credentials`, or the files `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` name) reach, and one Alibaba Cloud login made with the aliyun CLI every account the profiles of `~/.aliyun/config.json` reach: all of them are synced and searched unless disabled (`polyctl gcp project enable`, `polyctl cf account enable`, `polyctl aws account enable` and `polyctl aliyun account enable` choose which ones are enabled). None is a default: a new resource goes where `--project` / `--account` says, else to the only enabled one, and with several a terminal lists them while a script gets exit code 5.
- Secrets in the OS keyring (macOS Keychain, Windows Credential Manager, Secret Service), falling back to a `0600` file; `config.yaml` never holds a secret.
- Domain routing: `polyctl dns list example.com` picks the right zone and account. A domain found in two accounts is reported, not guessed; `--profile` and `--platform` pick one (two Cloudflare accounts of one login: `--account` of the `cf` commands).
- Reverse lookup: `polyctl find 203.0.113.10` lists the instances, load balancers, elastic / static IPs and database endpoints holding an address or DNS name, in every account; `polyctl find web-1` finds them by name or id.
- Certificates: `polyctl cert ensure` issues and renews Let's Encrypt certificates through DNS-01; `polyctl cert deploy` puts them on Alibaba Cloud ALB and CAS, GCP HTTPS proxies and AWS ACM.
- Cloud resources: instances (EC2, Compute Engine, ECS), security groups and firewalls, load balancers, EBS volumes and Compute Engine disks with their snapshots, RDS, CloudFront distributions, key pairs, elastic IPs, VPCs and platform certificates.
- Reachable instances: `instance create` opens SSH (Linux) or RDP (Windows) to the public IP of the machine that runs polyctl, through one `polyctl-bastion-ssh` / `-rdp` group per network that keeps one entry per machine and replaces it when the IP changes; `<platform> ... instance access <instance>` does the same for an existing instance, and `--access=false` or `defaults.<platform>.access: false` turns it off ([Opening the login port](docs/instances.md#opening-the-login-port)).
- Idempotent `ensure` commands that change only what differs and print a change report; `--dry-run` on any write command; destructive commands ask first (`--yes` in scripts).
- `table`, `json` and `yaml` output; distinct exit codes; shell completion for bash, zsh, fish and PowerShell.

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
