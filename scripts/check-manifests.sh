#!/usr/bin/env bash
# =============================================================================
# check-manifests.sh: the crate manifests follow the workspace's rules
# =============================================================================
#   - [workspace.lints] denies missing_debug_implementations, and every crate
#     takes its lints from there (`[lints]` with only `workspace = true`);
#   - no crate writes a dependency with a path of its own, and a dependency on
#     a crate of the workspace is `{ workspace = true }`;
#   - every crate has a LICENSE file, and lists it when it has an include list;
#   - every dependency on a crate of the workspace resolves to that crate's
#     directory and carries the workspace's version, which `cargo package`
#     needs.
#
# Usage:
#   ./scripts/check-manifests.sh [workspace directory]
#
# The directory defaults to the repository's top level. Needs cargo and
# python3 (3.11 or newer, for tomllib). Exits 1 and names each crate and rule
# that fails.
# =============================================================================
set -euo pipefail

ROOT=${1:-$(git rev-parse --show-toplevel)}
METADATA=$(cargo metadata --no-deps --format-version 1 --manifest-path "$ROOT/Cargo.toml")

METADATA=$METADATA python3 -I - "$ROOT" <<'PYTHON'
import json
import os
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1]).resolve()
metadata = json.loads(os.environ["METADATA"])
workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
version = workspace.get("package", {}).get("version")
packages = [p for p in metadata["packages"] if p["id"] in metadata["workspace_members"]]
members = {p["name"]: Path(p["manifest_path"]).parent.resolve() for p in packages}
failures = []

level = workspace.get("lints", {}).get("rust", {}).get("missing_debug_implementations")
if (level.get("level") if isinstance(level, dict) else level) != "deny":
    failures.append('[workspace.lints.rust] must set missing_debug_implementations = "deny"')


def dependency_tables(manifest):
    """Every dependency table of a manifest, target-specific ones included."""
    sections = [manifest, *manifest.get("target", {}).values()]
    kinds = ("dependencies", "dev-dependencies", "build-dependencies")
    return [(kind, section.get(kind, {})) for section in sections for kind in kinds]


for package in sorted(packages, key=lambda p: p["name"]):
    name = package["name"]
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
    # The licence asks for its text to go with every copy, so each crate ships it.
    if not (Path(package["manifest_path"]).parent / "LICENSE").is_file():
        failures.append(f"{name}: has no LICENSE file to ship")
    include = manifest.get("package", {}).get("include")
    if include is not None and "/LICENSE" not in include:
        failures.append(f"{name}: include leaves out /LICENSE")
    if manifest.get("lints") != {"workspace": True}:
        failures.append(f"{name}: take the lints from the workspace ([lints] workspace = true)")
    for kind, table in dependency_tables(manifest):
        for key, spec in sorted(table.items()):
            entry = spec if isinstance(spec, dict) else {"version": spec}
            if "path" in entry:
                failures.append(f"{name}: {kind}.{key} writes a path of its own")
            if entry.get("package", key) in members and entry.get("workspace") is not True:
                failures.append(f"{name}: {kind}.{key} must come from [workspace.dependencies]")
    for dependency in package["dependencies"]:
        target = members.get(dependency["name"])
        if target is None:
            continue
        path = dependency.get("path")
        if path is None or Path(path).resolve() != target:
            failures.append(f"{name}: {dependency['name']} must resolve to {target}")
        if dependency["req"] != f"^{version}":
            failures.append(
                f"{name}: {dependency['name']} is at '{dependency['req']}', expected version {version}"
            )

for failure in failures:
    print(f"check-manifests: {failure}", file=sys.stderr)
sys.exit(1 if failures else 0)
PYTHON
