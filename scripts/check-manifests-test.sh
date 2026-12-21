#!/usr/bin/env bash
# Tests for check-manifests.sh: each case builds a two-crate workspace in a scratch
# directory, changes one manifest, and checks that the script accepts or rejects it.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$REPO_DIR/scripts/check-manifests.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0

# A workspace that follows every rule: ws-b depends on ws-a through the workspace.
make_workspace() {
  rm -rf "$WORK/ws"
  mkdir -p "$WORK/ws/a/src" "$WORK/ws/b/src" "$WORK/ws/b/tests"
  touch "$WORK/ws/a/src/lib.rs" "$WORK/ws/b/src/lib.rs" "$WORK/ws/b/tests/main.rs"
  echo licence >"$WORK/ws/LICENSE"
  ln -s ../LICENSE "$WORK/ws/a/LICENSE"
  ln -s ../LICENSE "$WORK/ws/b/LICENSE"
  cat >"$WORK/ws/Cargo.toml" <<'TOML'
[workspace]
members = ["a", "b"]
resolver = "2"

[workspace.package]
version = "0.1.0"
edition = "2021"

[workspace.dependencies]
ws-a = { version = "0.1.0", path = "a" }

[workspace.lints.rust]
missing_debug_implementations = "deny"
TOML
  for crate in a b; do
    cat >"$WORK/ws/$crate/Cargo.toml" <<TOML
[package]
name = "ws-$crate"
version.workspace = true
edition.workspace = true

[lints]
workspace = true
TOML
  done
  printf '\n[dependencies]\nws-a = { workspace = true }\n' >>"$WORK/ws/b/Cargo.toml"
}

# check <ok|fail> <what the report must say, empty for ok> <description> <file under the
# workspace> <sed script, append:<text>, or remove>
check() {
  local want=$1 says=$2 what=$3 file=$4 edit=$5 got
  make_workspace
  if [[ $edit == remove ]]; then
    rm "$WORK/ws/$file"
  elif [[ $edit == append:* ]]; then
    printf '%b\n' "${edit#append:}" >>"$WORK/ws/$file"
  elif [[ -n $edit ]]; then
    sed -i "$edit" "$WORK/ws/$file"
  fi
  if "$CHECK" "$WORK/ws" >"$WORK/out" 2>&1; then got=ok; else got=fail; fi
  if [[ $got != "$want" ]]; then
    echo "FAIL: want $want, got $got for: $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  elif [[ -n $says ]] && ! grep -qF -- "$says" "$WORK/out"; then
    echo "FAIL: the report does not say '$says' for: $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  fi
}

HAND_PATH='s/^ws-a = .*/ws-a = { version = "0.1.0", path = "..\/a" }/'

check ok '' 'a workspace that follows the rules' Cargo.toml ''
check ok '' 'other path keys: [lib], [[test]], a comment' b/Cargo.toml \
  'append:\n[lib]\npath = "src/lib.rs"\n\n[[test]]\nname = "main"\npath = "tests/main.rs"\n# path = "elsewhere"'
check ok '' 'the workspace lint as a table with a priority' Cargo.toml \
  's/^missing_debug_implementations = .*/missing_debug_implementations = { level = "deny", priority = -1 }/'
check fail "ws-b: ws-a is at '*', expected version 0.1.0" 'the workspace table has no version' \
  Cargo.toml 's/^ws-a = .*/ws-a = { path = "a" }/'
check fail "ws-b: ws-a is at '^0.2.0', expected version 0.1.0" 'the workspace table has another version' \
  Cargo.toml 's/^ws-a = .*/ws-a = { version = "0.2.0", path = "a" }/'
check fail 'ws-b: dependencies.ws-a writes a path of its own' 'a crate writes its own path' \
  b/Cargo.toml "$HAND_PATH"
check fail 'ws-b: dependencies.ws-a writes a path of its own' 'a crate writes its own quoted path' \
  b/Cargo.toml 's/^ws-a = .*/ws-a = { version = "0.1.0", "path" = "..\/a" }/'
check fail 'ws-b: ws-a must resolve to' 'a crate takes a workspace crate from the registry' \
  b/Cargo.toml 's/^ws-a = .*/ws-a = "0.1.0"/'
check fail 'ws-b: dependencies.alias must come from [workspace.dependencies]' \
  'a crate renames a workspace crate it writes by hand' b/Cargo.toml \
  's/^ws-a = .*/alias = { package = "ws-a", version = "0.1.0", path = "..\/a" }/'
check fail 'ws-b: dev-dependencies.ws-a writes a path of its own' 'a dev-dependency with its own path' \
  b/Cargo.toml "s/^\\[dependencies\\]\$/[dev-dependencies]/; $HAND_PATH"
check fail 'ws-b: build-dependencies.ws-a writes a path of its own' 'a build-dependency with its own path' \
  b/Cargo.toml "s/^\\[dependencies\\]\$/[build-dependencies]/; $HAND_PATH"
check fail 'ws-b: dependencies.ws-a writes a path of its own' 'a target dependency with its own path' \
  b/Cargo.toml "s/^\\[dependencies\\]\$/[target.'cfg(unix)'.dependencies]/; $HAND_PATH"
check fail 'ws-a: take the lints from the workspace' 'a crate without [lints]' \
  a/Cargo.toml '/^\[lints\]$/,$d'
check fail 'ws-a: take the lints from the workspace' 'a crate with lints of its own' a/Cargo.toml \
  's/^\[lints\]$/[lints.rust]/; s/^workspace = true$/missing_debug_implementations = "deny"/'
# Cargo itself refuses this one, before the script reads anything.
check fail 'cannot override `workspace.lints`' 'a crate with [lints] and another key' \
  a/Cargo.toml 's/^workspace = true$/workspace = true\nclippy = { all = "deny" }/'
check fail 'must set missing_debug_implementations = "deny"' 'the workspace lint is only a warning' \
  Cargo.toml 's/^missing_debug_implementations = .*/missing_debug_implementations = "warn"/'
check fail 'must set missing_debug_implementations = "deny"' 'the workspace lint is gone' \
  Cargo.toml '/^missing_debug_implementations/d'
check ok '' 'an include list with the licence' a/Cargo.toml \
  's/^edition.workspace = true$/edition.workspace = true\ninclude = ["\/src", "\/LICENSE"]/'
check fail 'ws-a: has no LICENSE file to ship' 'a crate without a licence file' a/LICENSE remove
check fail 'ws-a: include leaves out /LICENSE' 'an include list without the licence' a/Cargo.toml \
  's/^edition.workspace = true$/edition.workspace = true\ninclude = ["\/src"]/'

exit "$FAILED"
