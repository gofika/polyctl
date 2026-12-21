# Releasing polyctl

For maintainers. End users do not need this.

## Cutting a release

```sh
git tag v0.1.0
git push origin v0.1.0
```

`.github/workflows/release.yml` then runs the tests and GoReleaser
(`.goreleaser.yaml`), which:

1. builds `polyctl` for macOS, Linux and Windows on amd64 and arm64 with the
   version baked in;
2. publishes a GitHub Release with `polyctl_<version>_<os>_<arch>.tar.gz`
   (`.zip` on Windows) and `checksums.txt`;
3. commits `Casks/polyctl.rb` to `gofika/homebrew-tap`;
4. commits `bucket/polyctl.json` to `gofika/scoop-bucket`.

The tag is the only source of the version. `install.sh` and `install.ps1`
resolve the latest release at run time, so they need no change per release.

Tags with a pre-release suffix (`v0.2.0-rc1`) are published as GitHub
pre-releases and do not touch the tap or the bucket.

## After a release

Deploy [polyctl.top](https://polyctl.top), whose documentation is the one of
this repository, and look at the home page when the release brings a platform
or a kind of resource:

```sh
cd site
npm ci
npm run deploy
```

## One-time setup

The default `GITHUB_TOKEN` can only write to `gofika/polyctl`. Pushing to the
tap and the bucket needs one token stored as the Actions secret
`RELEASE_GITHUB_TOKEN` (repository or organization level): a fine-grained
personal access token with Contents read and write on both
`gofika/homebrew-tap` and `gofika/scoop-bucket`.

When the secret is missing the release still publishes; the tap and the
bucket are skipped.

Both repositories must exist before the first tag, be public, and have at
least one commit (a README is enough) so that the default branch exists.
GoReleaser does not create them: with a token set and the repository missing,
the GitHub Release is published first and the run then fails, and the same
tag cannot simply be re-run because its assets already exist. A fine-grained
token also cannot be granted access to a repository that does not exist yet.

## Dry run

```sh
goreleaser check
goreleaser release --snapshot --clean --skip=publish
```

The archives, the generated cask (`dist/homebrew/Casks/polyctl.rb`) and the
Scoop manifest (`dist/scoop/bucket/polyctl.json`) land in `dist/`.
