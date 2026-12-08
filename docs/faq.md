# FAQ

Questions that come up when using polyctl, by platform.

- [AWS: why does the console login expire, and how long does it last?](#aws-why-does-the-console-login-expire-and-how-long-does-it-last)
- [AWS: where is the session duration set?](#aws-where-is-the-session-duration-set)
- [AWS: can I log in once and keep using it?](#aws-can-i-log-in-once-and-keep-using-it)
- [AWS: how do I work on several AWS accounts?](#aws-how-do-i-work-on-several-aws-accounts)
- [Alibaba Cloud: how do I work on several Alibaba Cloud accounts?](#alibaba-cloud-how-do-i-work-on-several-alibaba-cloud-accounts)
- [Instances: SSH or RDP stopped working after my IP changed](#instances-ssh-or-rdp-stopped-working-after-my-ip-changed)

## AWS: why does the console login expire, and how long does it last?

A login with `--set method=console` (the flow of `aws login`) opens a sign-in session of the AWS console. AWS Sign-In hands out credentials of 15 minutes and a refresh token bound to a key of this machine. polyctl stores both and renews the credentials before they expire, also during a long wait in one command.

The refresh token is only good for as long as the sign-in session lasts. When it is over, AWS Sign-In refuses the refresh and every AWS command of that account fails with exit code 3:

```
unauthorized: the AWS console login has expired; run `polyctl auth login aws --profile <name>`
```

A changed password of the console identity ends the session as well. `polyctl auth status` shows the same text in the row of the account. Log in again with the command it names.

How long a session lasts is a setting of AWS Sign-In, not of polyctl: 12 hours by default ([Login for AWS local development using console credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html)). To sign in once and keep working, log in with `--create-key` instead: see the next questions.

## AWS: where is the session duration set?

In the account, by an administrator, as described in the [AWS Sign-In User Guide](https://docs.aws.amazon.com/signin/latest/userguide/). The change applies to new sessions only: run `polyctl auth login aws --profile <name>` once more after it.

## AWS: can I log in once and keep using it?

Yes: `polyctl auth login aws --create-key` (recommended). It signs in to the AWS console once, then creates an IAM access key, which does not expire, and logs in with that key from then on; scripts and cron jobs keep working. The console login alone (`--set method=console`) creates nothing in the account, but ends with its sign-in session.

| Choice | Lasts | Notes |
| --- | --- | --- |
| `--create-key` | until the key is deleted | One browser sign-in. The key is of the console identity when it is an IAM user; for a role or the root user polyctl creates the IAM user `polyctl-login-<user>@<hostname>` with the same rights. `auth logout` can delete the key. |
| `method=console` with a longer session duration | as long as the session duration set for the account | Set by an administrator, see above. |
| `method=keys` with the access key of an IAM user | until the key is deleted or deactivated | `polyctl auth login aws --profile <name> --set method=keys`. Suits scripts and machines nobody logs in on. |
| `method=profile` | as the profile of `~/.aws/config` it names | Nothing is gained when that profile is an `aws login` or IAM Identity Center one: its session has its own duration. |

See [Accounts: AWS](accounts.md#aws) for the login flows.

## AWS: how do I work on several AWS accounts?

Log in once with `--set method=profile`: the login works on every AWS account the profiles of `~/.aws/config` and `~/.aws/credentials` reach, and none of them is a default: something new goes to the account `--account` names, else to the only enabled one; with several, a terminal lists them and a script gets exit code 5. `polyctl aws account list` shows the accounts, `polyctl aws account disable <aws-profile|account-id>` keeps one out, and `--account <aws-profile|account-id>` names one for a single command. See [AWS: Accounts](platforms/aws.md#accounts). A login made with the AWS console or access keys works on its one account: log in under several polyctl profiles for several of them.

## Alibaba Cloud: how do I work on several Alibaba Cloud accounts?

Configure them in the aliyun CLI (`aliyun configure --profile <name>`), then log in once with `polyctl auth login aliyun --set site=cn --set method=aliyun_profile`: the login works on every account the profiles of `~/.aliyun/config.json` reach, a profile added later included, and copies no key. `polyctl aliyun account list` shows the accounts, `polyctl aliyun account disable <cli-profile|account-id>` keeps one out, and `--account <cli-profile|account-id>` names one for a single command. See [Alibaba Cloud: Accounts](platforms/aliyun.md#accounts). A login made with an AccessKey works on its one account.

## Instances: SSH or RDP stopped working after my IP changed

The login port of an instance polyctl created is open to the public IP this machine had then, through the group `polyctl-bastion-ssh` (Windows: `polyctl-bastion-rdp`). Run the access command of the platform once from the new address:

```sh
polyctl aws ec2 instance access web-1
polyctl gcp compute instance access web-1
polyctl aliyun ecs instance access web-1
```

It replaces this machine's former entry with the new address and keeps the entries of other machines. `--ip <addr>` lets in another address instead of the detected one. See [Opening the login port](instances.md#opening-the-login-port).
