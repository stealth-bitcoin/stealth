#!/usr/bin/env bash
# Tests for check-packages.sh: each case writes a small workspace and its .crate files in a
# scratch directory, changes one thing, and checks that the script accepts or rejects it.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$REPO_DIR/scripts/check-packages.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
WS="$WORK/ws"

# The workspace: three crates at 0.1.0, the licence at its root.
make_workspace() {
  local name
  rm -rf "$WORK"/ws "$WORK"/src
  mkdir -p "$WS/target/package"
  printf 'MIT License\n\nThe licence text.\n' >"$WS/LICENSE"
  printf '[workspace]\nmembers = [%s]\nresolver = "2"\n' '"model", "api", "cli"' >"$WS/Cargo.toml"
  for name in model api cli; do
    mkdir -p "$WS/$name/src"
    touch "$WS/$name/src/lib.rs"
    printf '[package]\nname = "stealth-%s"\nversion = "0.1.0"\nedition = "2021"\n' "$name" \
      >"$WS/$name/Cargo.toml"
  done
}

# pack <crate> <version> [change: no-license | license-link | license-empty | license-path | tests]
pack() {
  local name=$1 version=$2 change=${3:-} root
  root="$WORK/src/$name-$version"
  mkdir -p "$root/src"
  touch "$root/Cargo.toml" "$root/src/lib.rs"
  cp "$WS/LICENSE" "$root/LICENSE"
  case $change in
    no-license) rm "$root/LICENSE" ;;
    license-link) rm "$root/LICENSE" && ln -s Cargo.toml "$root/LICENSE" ;;
    license-empty) : >"$root/LICENSE" ;;
    license-path) printf '../LICENSE' >"$root/LICENSE" ;;
    tests) mkdir -p "$root/tests" && touch "$root/tests/main.rs" ;;
  esac
  tar czf "$WS/target/package/$name-$version.crate" -C "$WORK/src" "$name-$version"
}

# check <ok|fail> <what the report must say> <description>; the packages are made before.
check() {
  local want=$1 says=$2 what=$3 got
  if env -u CARGO_TARGET_DIR "$CHECK" "$WS" >"$WORK/out" 2>&1; then got=ok; else got=fail; fi
  if [[ $got != "$want" ]]; then
    echo "FAIL: want $want, got $got for: $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  elif [[ -n $says ]] && ! grep -qF -- "$says" "$WORK/out"; then
    echo "FAIL: the report does not say '$says' for: $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  fi
  make_workspace
}

# case <crate to change> <change>: every crate packed at 0.1.0, one of them changed.
case_with() {
  local name
  for name in stealth-model stealth-api stealth-cli; do
    if [[ $name == "$1" ]]; then pack "$name" 0.1.0 "$2"; else pack "$name" 0.1.0; fi
  done
}

make_workspace
case_with '' ''
check ok '' 'packages as they should be'
case_with stealth-model tests
check ok '' 'a library crate ships its tests'
case_with stealth-model no-license
check fail 'stealth-model-0.1.0 has no LICENSE' 'a package without a licence'
case_with stealth-cli license-link
check fail 'stealth-cli-0.1.0 has no LICENSE' 'a licence that is a link'
case_with stealth-model license-empty
check fail 'stealth-model-0.1.0 has a LICENSE that is not the root one' 'an empty licence'
case_with stealth-api license-path
check fail 'stealth-api-0.1.0 has a LICENSE that is not the root one' 'a licence holding a path'
case_with stealth-api tests
check fail 'stealth-api-0.1.0 ships tests/' 'the API ships its tests'
case_with stealth-cli tests
check fail 'stealth-cli-0.1.0 ships tests/' 'the CLI ships its tests'
pack stealth-model 0.1.0 && pack stealth-api 0.1.0
check fail 'no package stealth-cli-0.1.0.crate' 'a crate without its package'
pack stealth-model 0.1.0 && pack stealth-api 0.1.0 && pack stealth-cli 0.0.9
check fail 'no package stealth-cli-0.1.0.crate' 'only a package of another version'
case_with '' '' && pack stealth-cli 0.0.9 no-license
check ok '' 'a stale package of another version next to the right one'
mkdir -p "$WS/extra/src" && touch "$WS/extra/src/lib.rs"
printf '[package]\nname = "stealth-extra"\nversion = "0.1.0"\nedition = "2021"\n' >"$WS/extra/Cargo.toml"
sed -i 's/"cli"]/"cli", "extra"]/' "$WS/Cargo.toml"
case_with '' '' && pack stealth-extra 0.1.0 no-license
check fail 'stealth-extra-0.1.0 has no LICENSE' 'a sixth crate of the workspace without a licence'

exit "$FAILED"
