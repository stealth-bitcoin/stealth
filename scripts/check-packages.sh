#!/usr/bin/env bash
# =============================================================================
# check-packages.sh: the .crate files hold what each crate must ship
# =============================================================================
# For each crate of the workspace, as `cargo metadata` names it, reads the
# package `cargo package --workspace` wrote, <name>-<version>.crate, and checks:
#   - it carries LICENSE as a regular file, the same as the root LICENSE;
#   - stealth-api and stealth-cli carry no tests/: their tests read the
#     repository around the crate and cannot run from a package.
#
# Usage:
#   ./scripts/check-packages.sh [workspace directory]
#
# The directory defaults to the repository's top level, and the packages are
# read from target/package under it, or under CARGO_TARGET_DIR when set.
# Exits 1 and names each package and rule that fails.
# =============================================================================
set -euo pipefail

ROOT=${1:-$(git rev-parse --show-toplevel)}
DIR=${CARGO_TARGET_DIR:-$ROOT/target}/package
FAILED=0

fail() {
  echo "check-packages: $1" >&2
  FAILED=1
}

CRATES=$(cargo metadata --no-deps --format-version 1 --manifest-path "$ROOT/Cargo.toml" \
  | jq -r '.workspace_members as $m | .packages[] | select(.id | IN($m[])) | "\(.name)-\(.version)"')

while read -r root; do
  crate="$DIR/$root.crate"
  if [[ ! -f $crate ]]; then
    fail "no package $root.crate in $DIR"
    continue
  fi
  listing=$(tar tvzf "$crate")
  if ! grep -Eq "^-.* $root/LICENSE\$" <<<"$listing"; then
    fail "$root has no LICENSE as a regular file"
  elif ! tar xzOf "$crate" "$root/LICENSE" | cmp -s - "$ROOT/LICENSE"; then
    fail "$root has a LICENSE that is not the root one"
  fi
  if [[ $root == stealth-api-* || $root == stealth-cli-* ]] && grep -q " $root/tests/" <<<"$listing"; then
    fail "$root ships tests/"
  fi
done <<<"$CRATES"

exit "$FAILED"
