#!/usr/bin/env bash
# =============================================================================
# test-each-commit.sh: check every commit a branch adds, oldest first
# =============================================================================
# For each commit of HEAD that <base> does not have, merges left out:
#   cargo fmt --all --check
#   cargo clippy --workspace --all-targets -- -D warnings
#   cargo test --workspace, with no bitcoind to be found
# and, where the commit touches frontend/: yarn install --immutable,
# yarn test --run and yarn build.
#
# The tests run with BITCOIND_EXE unset, and each PATH directory that holds
# a bitcoind is replaced by a directory of links to everything else in it.
# A test that needs a node then stops at once on corepc-node's "`bitcoind`
# executable is required" error; those stops are counted and let through,
# as the full suite runs on the branch head with a node. Any other failure
# fails the commit.
#
# Usage:
#   ./scripts/test-each-commit.sh origin/main
#
# Needs a clean work tree. Stops at the first commit that fails, names it,
# and puts HEAD back where it was; a file the checks change is put back too.
# =============================================================================
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <base>, e.g. origin/main" >&2
  exit 2
fi

# Run from a copy: the commits being checked out may change or remove this file.
if [[ -z ${TEST_EACH_COMMIT_COPY:-} ]]; then
  copy=$(mktemp)
  cp "${BASH_SOURCE[0]}" "$copy"
  TEST_EACH_COMMIT_COPY=$copy exec bash "$copy" "$@"
fi
trap 'rm -f "$TEST_EACH_COMMIT_COPY"' EXIT

BASE=$1
cd "$(git rev-parse --show-toplevel)"

if ! git diff --quiet HEAD --; then
  echo "test-each-commit: commit or stash the uncommitted changes first" >&2
  exit 2
fi

START=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)
COMMITS=$(git rev-list --reverse --no-merges "$BASE..HEAD")
LOG=$(mktemp)
SHADOW=$(mktemp -d)
restore() {
  git reset -q --hard
  git checkout -q "$START"
  rm -rf "$TEST_EACH_COMMIT_COPY" "$LOG" "$SHADOW"
}
trap restore EXIT

# Prints PATH with each directory that holds a bitcoind replaced by links to its other files.
path_without_bitcoind() {
  local dir n=0 shadowed=() files=()
  IFS=: read -ra dirs <<<"$PATH"
  for dir in "${dirs[@]}"; do
    if [[ -n $dir && -x $dir/bitcoind ]]; then
      n=$((n + 1))
      mkdir "$SHADOW/$n"
      files=()
      for f in "$dir"/*; do
        if [[ -e $f && ${f##*/} != bitcoind ]]; then files+=("$f"); fi
      done
      if [[ ${#files[@]} -gt 0 ]]; then ln -s "${files[@]}" "$SHADOW/$n/"; fi
      shadowed+=("$SHADOW/$n")
    else
      shadowed+=("$dir")
    fi
  done
  (IFS=:; echo "${shadowed[*]}")
}
NO_NODE_PATH=$(path_without_bitcoind)

# A shell that starts a job in the background ignores SIGINT for it; the tests that wait
# for Ctrl-C need it back. env --default-signal is GNU coreutils 8.31 or later.
DEFAULT_INT=()
if env --default-signal=INT true 2>/dev/null; then DEFAULT_INT=(--default-signal=INT); fi

# Lists each failed test that did not stop for want of a node, and each test binary that
# gave no result; exits 1 if there is any, or if nothing failed at all. The failed tests are
# read from the list libtest prints under the last "failures:" line before a binary's
# "test result:", which no output of a test or of its child processes can split or hide.
UNEXPLAINED='
  /^ *(Running|Doc-tests) / { bin = $0; ran[bin] = 1; name = ""; listing = 0; n = 0 }
  /^failures:$/ { listing = 1; n = 0; next }
  /^---- .* stdout ----$/ {
    name = $0; sub(/^---- /, "", name); sub(/ stdout ----$/, "", name)
  }
  /`bitcoind` executable is required/ { if (name != "") nonode[bin, name] = 1 }
  listing && /^    / { listed[++n] = substr($0, 5) }
  /^test result: / {
    result[bin] = 1; listing = 0
    for (i = 1; i <= n; i++) failed[bin, listed[i]] = 1
    n = 0
  }
  END {
    for (k in failed) {
      split(k, p, SUBSEP)
      if (k in nonode) skipped++
      else { print "test-each-commit: " p[2] " failed in" p[1]; bad++ }
    }
    for (b in ran) if (!(b in result)) { print "test-each-commit: no result from" b; bad++ }
    if (bad || !skipped) exit 1
    print "test-each-commit: tests that need a node, left to the head: " skipped
  }'

# No colours: the awk patterns above read cargo's lines from their first character.
run_tests() {
  env ${DEFAULT_INT[@]+"${DEFAULT_INT[@]}"} -u BITCOIND_EXE PATH="$NO_NODE_PATH" \
    cargo test --workspace --no-fail-fast --color never 2>&1 | tee "$LOG"
  if [[ ${PIPESTATUS[0]} == 0 ]]; then
    awk "$UNEXPLAINED" "$LOG" || true # nothing failed: no count to print
    return 0
  fi
  awk "$UNEXPLAINED" "$LOG"
}

run_frontend() {
  if git diff --quiet "$1^" "$1" -- frontend/ || [[ ! -f frontend/package.json ]]; then
    return 0
  fi
  (cd frontend && yarn install --immutable && yarn test --run && yarn build)
}

# Called in a condition, where set -e does not apply: every step is chained.
check() {
  cargo fmt --all --check \
    && cargo clippy --workspace --all-targets -- -D warnings \
    && run_tests \
    && run_frontend "$1"
}

for sha in $COMMITS; do
  git checkout -q --detach "$sha"
  echo "=== $(git log -1 --format='%h %s' "$sha")"
  if ! check "$sha"; then
    echo "test-each-commit: $(git log -1 --format='%h %s' "$sha") fails" >&2
    exit 1
  fi
  git reset -q --hard
done
echo "test-each-commit: $(wc -w <<<"$COMMITS") commits ok"
