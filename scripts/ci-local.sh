#!/usr/bin/env bash
# Runs locally what .github/workflows/ci.yml runs on GitHub, before a push.
#
# - gofmt, go vet and go test on this machine;
# - go vet and compiled (not run) tests for linux, darwin and windows,
#   so code that does not build on another platform fails here;
#   plus a check that tests moving the home directory also set USERPROFILE;
# - go test in a temporary worktree checked out with CRLF line endings,
#   as actions/checkout does on windows-latest (core.autocrlf=true);
# - go test with TMPDIR at a path holding a backslash sequence ("\U"), a
#   space and a non-ASCII letter, so a test that writes a t.TempDir() path
#   unescaped into JSON, YAML, a shell command or a glob pattern fails here
#   as it does with the C:\Users\... paths of windows-latest;
# - a check that every package whose tests reach the inventory database has
#   a TestMain calling inventorytest.Main, which fails a test run that
#   leaves an inventory open (Windows cannot remove an open file when the
#   test's temporary directory is removed; macOS and Linux can);
# - a build of the polyctl binary for every .goreleaser.yaml target;
# - shellcheck of the install scripts, and a parse of install.ps1 when
#   pwsh is installed;
# - a build of the pages of polyctl.top (site/), which hold README.md and
#   docs/: a link that leads nowhere fails it. GitHub does not run this one.
#
# The checks run in parallel; the script exits non-zero when any fails.
# Usage: scripts/ci-local.sh
set -u

root=$(git rev-parse --show-toplevel)
cd "$root" || exit 1
logs=$(mktemp -d)
crlf=""
# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
	if [ -n "$crlf" ]; then
		git worktree remove --force "$crlf" >/dev/null 2>&1
	fi
	rm -rf "$logs"
}
trap cleanup EXIT

check_host() {
	local out
	out=$(gofmt -l .)
	if [ -n "$out" ]; then
		echo "gofmt: files need formatting:"
		echo "$out"
		return 1
	fi
	go vet ./... && go test ./...
}

check_cross() {
	local goos=$1 pkg f
	if [ "$goos" = windows ]; then
		# os.UserHomeDir reads USERPROFILE on Windows, not HOME: a test
		# that moves the home directory has to set both.
		for f in $(git grep -l 'Setenv("HOME"' -- '*_test.go'); do
			if ! grep -q 'Setenv("USERPROFILE"' "$f"; then
				echo "$f sets HOME but not USERPROFILE (os.UserHomeDir on Windows)"
				return 1
			fi
		done
	fi
	GOOS=$goos GOARCH=amd64 go vet ./... || return 1
	for pkg in $(go list ./...); do
		GOOS=$goos GOARCH=amd64 go test -c -o /dev/null "$pkg" || return 1
	done
}

check_crlf() {
	git -c core.autocrlf=true worktree add --quiet --detach "$crlf" HEAD || return 1
	(cd "$crlf" && go test ./...)
}

# check_paths runs the tests with TMPDIR at a path that breaks wherever a
# test splices a temporary path into a text without escaping it: "\U" is an
# invalid escape in JSON and a Go string, the space splits a shell word, the
# backslash is an escape in a glob pattern. Windows paths hold backslashes;
# this path makes the same mistakes fail on macOS.
check_paths() {
	local tmp
	tmp="$logs/paths/win\\Users dir é"
	mkdir -p "$tmp" || return 1
	TMPDIR=$tmp go test ./...
}

# check_testmain fails when a package whose tests reach the inventory has no
# TestMain calling inventorytest.Main (see internal/inventory/inventorytest).
check_testmain() {
	local ip dir inv missing=0
	while IFS='|' read -r ip dir inv; do
		[ -n "$inv" ] || continue
		if ! grep -Eqs '^[[:space:]]*(func TestMain\(m \*testing\.M\) \{ )?os\.Exit\(inventorytest\.Main\(m\)\)' "$dir"/*_test.go; then
			echo "${ip%.test}: its tests reach the inventory but no TestMain calls inventorytest.Main"
			missing=1
		fi
	done < <(go list -test -f '{{if eq .Name "main"}}{{.ImportPath}}|{{.Dir}}|{{range .Deps}}{{if eq . "github.com/gofika/polyctl/internal/inventory"}}inv{{end}}{{end}}{{end}}' ./... | grep '\.test|')
	return "$missing"
}

# check_release builds the binary for every target of .goreleaser.yaml
# (CGO off, as the release builds it), so a release tag cannot fail to build.
check_release() {
	local goos goarch out
	for goos in darwin linux windows; do
		for goarch in amd64 arm64; do
			out="$logs/polyctl-$goos-$goarch"
			CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath -o "$out" ./cmd/polyctl || return 1
			echo "built $goos/$goarch"
			rm -f "$out"
		done
	done
}

check_scripts() {
	shellcheck install.sh scripts/*.sh || return 1
	if command -v pwsh >/dev/null 2>&1; then
		# shellcheck disable=SC2016 # $e and $null are PowerShell variables
		pwsh -NoProfile -Command '$e = $null; [System.Management.Automation.Language.Parser]::ParseFile("'"$root"'/install.ps1", [ref]$null, [ref]$e) | Out-Null; if ($e) { $e; exit 1 }'
	else
		echo "pwsh not installed: install.ps1 not parsed"
	fi
}

# check_site builds the pages of polyctl.top. They hold README.md and docs/, so
# a broken link in those fails here and not when the site is deployed.
check_site() {
	if ! command -v node >/dev/null 2>&1; then
		echo "node not installed: the site not built"
		return 0
	fi
	cd site || return 1
	if [ ! -d node_modules/markdown-it ]; then
		npm ci --omit=dev --prefer-offline --no-audit --no-fund || return 1
	fi
	node build.mjs
}

# The CRLF worktree tests the committed HEAD; warn when the tree differs.
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
	echo "note: uncommitted changes are not in the CRLF worktree check (it tests HEAD)"
fi
crlf="$logs/crlf"

names=(host linux darwin windows crlf paths testmain release scripts site)
check_host >"$logs/host.log" 2>&1 &
pids=($!)
for goos in linux darwin windows; do
	check_cross "$goos" >"$logs/$goos.log" 2>&1 &
	pids+=($!)
done
check_crlf >"$logs/crlf.log" 2>&1 &
pids+=($!)
check_paths >"$logs/paths.log" 2>&1 &
pids+=($!)
check_testmain >"$logs/testmain.log" 2>&1 &
pids+=($!)
check_release >"$logs/release.log" 2>&1 &
pids+=($!)
check_scripts >"$logs/scripts.log" 2>&1 &
pids+=($!)
(check_site) >"$logs/site.log" 2>&1 &
pids+=($!)

failed=0
for i in "${!names[@]}"; do
	if wait "${pids[$i]}"; then
		echo "ok    ${names[$i]}"
	else
		echo "FAIL  ${names[$i]}"
		sed 's/^/      /' "$logs/${names[$i]}.log" | tail -40
		failed=1
	fi
done
exit "$failed"
