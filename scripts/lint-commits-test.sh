#!/usr/bin/env bash
# Tests for lint-commits.sh: each case commits one message in a scratch repository and
# checks that the script accepts or rejects it.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LINT="$REPO_DIR/scripts/lint-commits.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git init -q -b main "$WORK/repo"
cd "$WORK/repo"
git config user.name test
git config user.email test@example.com
git config commit.gpgsign false
cp "$REPO_DIR/CONTRIBUTING.md" CONTRIBUTING.md
git add CONTRIBUTING.md
git commit -q -m "Initial commit, older history that is never checked."
BASE=$(git rev-parse HEAD)

LONG_LINE=$(printf 'x%.0s' {1..73})
FAILED=0

# check <ok|fail> <message, with \n for new lines> [text the report must contain]
check() {
  local want=$1 message=$2 says=${3:-} got
  git checkout -q --detach "$BASE"
  git commit -q --allow-empty --cleanup=verbatim -m "$(printf '%b' "$message")"
  if "$LINT" "$BASE..HEAD" >"$WORK/out" 2>&1; then got=ok; else got=fail; fi
  if [[ $got != "$want" ]]; then
    echo "FAIL: want $want, got $got for: $message"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  elif [[ -n $says ]] && ! grep -qF "$says" "$WORK/out"; then
    echo "FAIL: the report does not say '$says' for: $message"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  fi
}

check ok   'engine: skip coinbase inputs in change detection'
check ok   'api, cli: take the same flags'
check ok   'doc: explain the setup\n\nThe body says why, wrapped at 72 columns.'
check ok   "doc: link the spec\n\nSee https://example.com/$LONG_LINE"
check ok   "test: show the case\n\n    an indented line of code that runs past the 72 columns limit $LONG_LINE"
check ok   'Revert "engine: skip coinbase inputs in change detection"\n\nThis reverts commit 0123456789abcdef0123456789abcdef01234567.'
check ok   'engine: add `TxGraph` support'
check fail 'feat(engine): add a detector'
check fail 'wallet: add a detector'
check fail 'engine add a detector'
check fail 'api,cli: take the same flags'
check fail 'api, wallet: take the same flags'
check fail 'engine: Add a detector'
check fail 'engine:add a detector'
check fail 'engine: '
check fail 'engine: add a detector.'
check fail "engine: add a detector that has a subject far longer than seventy-two chars"
check fail 'engine: add a detector\nwith no blank line'
check fail "engine: add a detector\n\n$LONG_LINE"
check fail 'fixup! engine: add a detector' 'squash it'
check fail 'squash! engine: add a detector' 'squash it'
check fail 'amend! engine: add a detector' 'squash it'
check ok   'Reapply "engine: skip coinbase inputs in change detection"\n\nThis reverts commit 0123456789abcdef0123456789abcdef01234567.'
check fail 'Revert the change detection'
check ok   "test: show the case\n\n\tan indented line of code that runs past the 72 columns limit $LONG_LINE"
check ok   'engine: add a detector\n\nCo-authored-by: Somebody With A Long Name <12345678+somebody@users.noreply.github.com>'
check fail "engine: add a detector\n\nNote: $LONG_LINE"
check ok   "engine: $(printf 'x%.0s' {1..64})"
check fail "engine: $(printf 'x%.0s' {1..65})"

# The areas come from the newest commit checked, so a branch can add an area and use it.
git checkout -q --detach "$BASE"
sed -i 's/ or `scripts`\./, `scripts` or `widget`./' CONTRIBUTING.md
git commit -q -am 'doc: add the widget area'
git commit -q --allow-empty -m 'widget: add a widget'
WIDGET=$(git rev-parse HEAD)
git checkout -q --detach "$BASE"
if ! "$LINT" "$BASE..$WIDGET" >"$WORK/out" 2>&1; then
  echo "FAIL: an area added by the branch itself was refused"
  sed 's/^/  /' "$WORK/out"
  FAILED=1
fi

# A tip whose CONTRIBUTING.md lists no areas is an error that says what to do, and
# --areas-from takes the list from another commit.
git rm -q CONTRIBUTING.md
git commit -q -m 'engine: add a detector'
status=0
"$LINT" "$BASE..HEAD" >"$WORK/out" 2>&1 || status=$?
if [[ $status != 2 ]] || ! grep -q 'rebase' "$WORK/out"; then
  echo "FAIL: a tip without the list of areas gave $status, not 2 and a hint to rebase"
  sed 's/^/  /' "$WORK/out"
  FAILED=1
fi
if ! "$LINT" --areas-from "$BASE" "$BASE..HEAD" >"$WORK/out" 2>&1; then
  echo "FAIL: --areas-from did not take the list from the given commit"
  sed 's/^/  /' "$WORK/out"
  FAILED=1
fi

# Only the commits of the range are checked: an older bad commit below the base is not.
git checkout -q --detach "$BASE"
git commit -q --allow-empty -m 'engine: add a detector'
if ! "$LINT" "$BASE..HEAD" >"$WORK/out" 2>&1; then
  echo "FAIL: a bad commit below the range was checked"
  FAILED=1
fi

# An empty range passes.
if ! "$LINT" "HEAD..HEAD" >"$WORK/out" 2>&1; then
  echo "FAIL: an empty range failed"
  FAILED=1
fi

# One bad commit among good ones fails the range and is named.
git checkout -q --detach "$BASE"
git commit -q --allow-empty -m 'engine: add a detector'
git commit -q --allow-empty -m 'Engine: add a detector'
BAD=$(git rev-parse --short HEAD)
git commit -q --allow-empty -m 'engine: add another detector'
if "$LINT" "$BASE..HEAD" >"$WORK/out" 2>&1 || ! grep -q "$BAD" "$WORK/out"; then
  echo "FAIL: the bad commit in the middle of a range was not reported"
  FAILED=1
fi

# Merge commits are left out.
git checkout -q -b side "$BASE"
git commit -q --allow-empty -m 'engine: add a detector'
git checkout -q --detach "$BASE"
git commit -q --allow-empty -m 'cli: add a flag'
git merge -q --no-ff -m "Merge branch 'side' into somewhere" side
if ! "$LINT" "$BASE..HEAD" >"$WORK/out" 2>&1; then
  echo "FAIL: a merge commit was checked"
  sed 's/^/  /' "$WORK/out"
  FAILED=1
fi

if [[ $FAILED == 0 ]]; then echo "lint-commits: all cases pass"; fi
exit $FAILED
