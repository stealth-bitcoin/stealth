#!/usr/bin/env bash
# =============================================================================
# lint-commits.sh: check the messages of a branch's own commits
# =============================================================================
# Checks the commit message rules of CONTRIBUTING.md on the commits that
# git rev-list selects with the given arguments, merges left out. Pass the
# commits a branch adds, never older history.
#
# Usage:
#   ./scripts/lint-commits.sh origin/main..HEAD
#   ./scripts/lint-commits.sh <sha> --not --remotes
#   ./scripts/lint-commits.sh --areas-from <commit> <rev-list arguments>
#
# The areas are the ones CONTRIBUTING.md lists at the newest commit checked,
# or at the commit --areas-from names. Exits 1 and names each commit that
# breaks a rule, and exits 2 when it cannot check.
# =============================================================================
set -euo pipefail

AREAS_FROM=
if [[ ${1:-} == --areas-from && $# -ge 2 ]]; then
  AREAS_FROM=$2
  shift 2
fi
if [[ $# -eq 0 ]]; then
  echo "usage: $0 [--areas-from <commit>] <rev-list arguments, e.g. origin/main..HEAD>" >&2
  exit 2
fi

COMMITS=$(git rev-list --no-merges --reverse "$@")
if [[ -z $COMMITS ]]; then
  echo "lint-commits: no commits to check"
  exit 0
fi

# The areas from the sentence "...where the area is the part touched: `a`, `b` ... or `c`."
AREAS_FROM=${AREAS_FROM:-$(git rev-list -n 1 "$@")}
AREAS=$(git show "$AREAS_FROM:CONTRIBUTING.md" 2>/dev/null \
  | tr '\n' ' ' \
  | sed -n 's/.*the area is the part touched: \([^.]*\)\..*/\1/p' \
  | grep -o '`[a-z][a-z0-9-]*`' \
  | tr -d '`' || true)
if [[ -z $AREAS ]]; then
  echo "lint-commits: no list of areas found in CONTRIBUTING.md at $AREAS_FROM;" \
    "rebase the branch onto main, whose CONTRIBUTING.md has it" >&2
  exit 2
fi
AREA_RE=$(echo "$AREAS" | paste -sd '|' -)
SUBJECT_RE="^($AREA_RE)(, ($AREA_RE))*: [^A-Z ].*$"

FAILED=0
report() {
  echo "$(git rev-parse --short "$1") $2: $3"
  FAILED=1
}

for sha in $COMMITS; do
  message=$(git log -1 --format=%B "$sha")
  subject=$(head -n 1 <<<"$message")

  if [[ $subject =~ ^(fixup|squash|amend)!\  ]]; then
    report "$sha" "$subject" "squash it into the commit it fixes"
    continue
  fi
  if [[ $subject =~ ^(Revert|Reapply)\ \".*\"$ ]]; then
    continue
  fi

  if ! [[ $subject =~ $SUBJECT_RE ]]; then
    report "$sha" "$subject" "subject is not 'area: subject' with areas from CONTRIBUTING.md, lower case after the colon"
  fi
  if (( ${#subject} > 72 )); then
    report "$sha" "$subject" "subject longer than 72 characters"
  fi
  if [[ $subject == *. ]]; then
    report "$sha" "$subject" "subject ends with a period"
  fi
  if [[ -n $(sed -n '2p' <<<"$message") ]]; then
    report "$sha" "$subject" "no blank line after the subject"
  fi
  while IFS= read -r line; do
    if (( ${#line} > 72 )) && [[ $line != *://* && $line != "    "* && $line != $'\t'* ]] \
      && ! [[ $line =~ ^[A-Za-z-]+-by:\  ]]; then
      report "$sha" "$subject" "body line longer than 72 characters: $line"
    fi
  done < <(tail -n +2 <<<"$message")
done

if [[ $FAILED == 0 ]]; then
  echo "lint-commits: ok, $(wc -w <<<"$COMMITS") checked"
fi
exit $FAILED
