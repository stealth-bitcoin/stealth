#!/usr/bin/env bash
# rust-version.sh: print `version=<rust-version>` from the root Cargo.toml, for CI.
# Fails when the workspace sets no rust-version, so the check cannot skip silently.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
VERSION=$(sed -n 's/^rust-version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
if [[ -z $VERSION ]]; then
  echo "rust-version.sh: no rust-version in Cargo.toml" >&2
  exit 1
fi
echo "version=$VERSION"
