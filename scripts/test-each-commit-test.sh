#!/usr/bin/env bash
# Tests for test-each-commit.sh on a scratch repository holding a two-crate workspace, with a
# stand-in yarn that records where it runs and a stand-in bitcoind that must stay hidden.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export CARGO_TARGET_DIR="$WORK/target"
# As in CI, where cargo colours its "Running" lines.
export CARGO_TERM_COLOR=always

mkdir -p "$WORK/bin" "$WORK/node"
cat >"$WORK/bin/yarn" <<'YARN'
#!/usr/bin/env bash
echo "$(git rev-parse --short HEAD) yarn $*" >>"$YARN_LOG"
# A check that rewrites a tracked file, as a tool may do with a lockfile.
if [[ -f yarn.lock ]]; then echo '# rewritten' >>yarn.lock; fi
if [[ $1 == test ]] && grep -q fail package.json; then exit 1; fi
YARN
# An env that, when asked, lacks --default-signal, as on macOS.
cat >"$WORK/bin/env" <<ENV
#!/bin/sh
case "\${NO_DEFAULT_SIGNAL:-}:\$1" in ?*:--default-signal*) exit 125 ;; esac
exec $(command -v env) "\$@"
ENV
printf '#!/bin/sh\nexit 1\n' >"$WORK/node/bitcoind"
chmod +x "$WORK/bin/yarn" "$WORK/bin/env" "$WORK/node/bitcoind"
export PATH="$WORK/bin:$WORK/node:$PATH" YARN_LOG="$WORK/yarn.log"
export BITCOIND_EXE="$WORK/node/bitcoind"

git init -q -b main "$WORK/repo"
cd "$WORK/repo"
git config user.name test
git config user.email test@example.com
git config commit.gpgsign false
mkdir -p scripts src tests frontend member/src
cp "$REPO_DIR/scripts/test-each-commit.sh" scripts/
cat >Cargo.toml <<'TOML'
[package]
name = "scratch"
version = "0.1.0"
edition = "2021"

[workspace]
members = ["member"]
TOML
cat >member/Cargo.toml <<'TOML'
[package]
name = "member"
version = "0.1.0"
edition = "2021"
TOML
printf '/target\n' >.gitignore
echo '{}' >frontend/package.json
echo '# lock' >frontend/yarn.lock
write_lib() { # write_lib <file> <body of fn value>
  printf 'pub fn value() -> u32 {\n    %s\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn value_is_two() {\n        assert_eq!(super::value(), 2);\n    }\n}\n' "$2" >"$1"
}
write_lib src/lib.rs 2
write_lib member/src/lib.rs 2
# An integration test that needs a node, written as the real ones fail without one: corepc-node's
# error, unwrapped. It must never see a bitcoind.
cat >tests/node.rs <<'RS'
#[test]
fn needs_a_node() {
    let on_path = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("bitcoind").exists()));
    let exe = std::env::var_os("BITCOIND_EXE");
    assert!(!on_path && exe.is_none(), "a bitcoind was found");
    println!("    captured output, indented like libtest's list of failures");
    panic!("bitcoind not found: `bitcoind` executable is required, provide it with BITCOIND_EXE");
}

#[test]
fn needs_no_node() {
    assert_eq!(scratch::value(), 2);
}

// A test that waits for Ctrl-C, like the CLI's prompt tests, needs SIGINT not ignored.
#[test]
fn sigint_is_not_ignored() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let ignored = status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .map_or(0, |v| u64::from_str_radix(v.trim(), 16).unwrap_or(0));
    if std::env::var_os("NO_DEFAULT_SIGNAL").is_none() {
        assert_eq!(ignored & 2, 0, "SIGINT is ignored");
    }
}
RS
git add -A
git commit -q -m 'base'
BASE=$(git rev-parse HEAD)
FAILED=0

# run_check <ok|fail> <what> [text the output must contain]
run_check() {
  local want=$1 what=$2 says=${3:-} got
  : >"$YARN_LOG"
  local trap_int=
  if [[ -n ${SIGINT_IGNORED:-} ]]; then trap_int="trap '' INT;"; fi
  if bash -c "$trap_int"' exec scripts/test-each-commit.sh "$1"' _ "$BASE" >"$WORK/out" 2>&1; then
    got=ok
  else
    got=fail
  fi
  if [[ $got != "$want" ]]; then
    echo "FAIL: want $want, got $got: $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  elif [[ -n $says ]] && ! grep -qF -- "$says" "$WORK/out"; then
    echo "FAIL: the output does not say '$says': $what"
    sed 's/^/  /' "$WORK/out"
    FAILED=1
  fi
}
# on_branch <branch>: the run left the checkout on that branch, with no tracked file changed.
on_branch() {
  if [[ $(git branch --show-current) != "$1" ]] || ! git diff --quiet HEAD --; then
    echo "FAIL: not back on $1 with a clean tree"
    git status --short | sed 's/^/  /'
    FAILED=1
  fi
}

# Every commit is checked, oldest first, and the checkout is left where it was. The test that
# needs a node is left to the head.
git checkout -q -b good "$BASE"
echo '// one' >>src/lib.rs && git commit -q -am 'one'
echo '// two' >>src/lib.rs && git commit -q -am 'two'
mkdir "$WORK/run-tmp"
TMPDIR="$WORK/run-tmp" run_check ok 'two good commits' 'need a node, left to the head: 1'
if [[ -n $(ls -A "$WORK/run-tmp") ]]; then
  echo "FAIL: the run left files in TMPDIR:"
  ls -A "$WORK/run-tmp" | sed 's/^/  /'
  FAILED=1
fi
if [[ $(grep '^=== ' "$WORK/out" | cut -d' ' -f2 | paste -sd' ') \
  != "$(git rev-parse --short HEAD~1) $(git rev-parse --short HEAD)" ]]; then
  echo "FAIL: the commits were not checked one by one, oldest first"
  sed 's/^/  /' "$WORK/out"
  FAILED=1
fi
on_branch good

# A commit in the middle whose test fails is caught though the head passes.
git checkout -q -b middle-test "$BASE"
write_lib src/lib.rs 3 && git commit -q -am 'break the value'
BAD=$(git rev-parse --short HEAD)
write_lib src/lib.rs 2 && git commit -q -am 'fix the value'
run_check fail 'a failing test in the middle' "$BAD"
on_branch middle-test

# Formatting, lints and tests are checked in every crate of the workspace, test code included.
git checkout -q -b member-fmt "$BASE"
write_lib member/src/lib.rs '      2' && git commit -q -am 'unformatted'
run_check fail 'an unformatted member crate'
git checkout -q -b member-clippy "$BASE"
printf '\npub fn lint() -> u32 {\n    return 1;\n}\n' >>member/src/lib.rs && git commit -q -am 'lint'
run_check fail 'a clippy warning in a member crate'
git checkout -q -b member-test "$BASE"
write_lib member/src/lib.rs 3 && git commit -q -am 'break the member'
run_check fail 'a failing test in a member crate'
git checkout -q -b test-clippy "$BASE"
printf '\n#[test]\nfn lint() -> () {}\n' >>tests/node.rs && git commit -q -am 'lint in a test'
run_check fail 'a clippy warning in an integration test'

# An integration test fails the commit unless it stopped for want of a node.
git checkout -q -b it-test "$BASE"
sed -i 's/scratch::value(), 2/scratch::value(), 3/' tests/node.rs && git commit -q -am 'break it'
run_check fail 'a failing integration test' 'needs_no_node'
git checkout -q -b it-abort "$BASE"
printf '#[test]\nfn aborts() {\n    std::process::abort();\n}\n' >tests/abort.rs
git add tests/abort.rs && git commit -q -m 'abort'
run_check fail 'a test binary that aborts' 'no result from'

# Every test binary runs, though an earlier one stopped for want of a node.
git checkout -q -b later-binary "$BASE"
printf '#[test]\nfn fails() {\n    assert_eq!(scratch::value(), 3);\n}\n' >tests/zz.rs
git add tests/zz.rs && git commit -q -m 'fail in a later binary'
run_check fail 'a failing test in a binary after the node stop' 'fails failed in'

# With one test thread, output of a child can split a failure from its test's line.
git checkout -q -b one-thread "$BASE"
cat >>tests/node.rs <<'RS'

#[test]
fn child_writes_to_stderr() {
    let status = std::process::Command::new("sh")
        .args(["-c", "echo noise >&2"])
        .status();
    assert!(status.is_ok_and(|s| s.success()));
    assert_eq!(scratch::value(), 3);
}
RS
git commit -q -am 'fail after a child wrote'
RUST_TEST_THREADS=1 run_check fail 'a failure split from its line' 'child_writes_to_stderr'

# A test build that fails, with no test to name, fails the commit.
git checkout -q -b link-error "$BASE"
printf 'extern "C" {\n    fn test_each_commit_missing();\n}\n\n#[test]\nfn links() {\n    unsafe { test_each_commit_missing() }\n}\n' >tests/link.rs
git add tests/link.rs && git commit -q -m 'link error'
run_check fail 'a test binary that does not link'

# An env without --default-signal leaves SIGINT as it came, and the run goes on.
git checkout -q good
NO_DEFAULT_SIGNAL=1 run_check ok 'an env without --default-signal'

# A line "failures:" in a failing test's output hides nothing, though another binary
# stopped for want of a node.
git checkout -q -b failures-line "$BASE"
printf '#[test]\nfn prints_a_failures_line() {\n    println!("failures:");\n    assert_eq!(scratch::value(), 3);\n}\n' >tests/other.rs
git add tests/other.rs && git commit -q -m 'print a failures line'
run_check fail 'a failing test that prints "failures:"' 'prints_a_failures_line failed in'

# SIGINT ignored by whoever started the script is not passed on to the tests.
git checkout -q good
SIGINT_IGNORED=1 run_check ok 'started with SIGINT ignored'

# bitcoind in the same directory as cargo and every other tool, as with a distribution package.
mkdir "$WORK/all"
IFS=: read -ra dirs <<<"$PATH"
for dir in "${dirs[@]}"; do
  for f in "$dir"/*; do
    if [[ -e $f && ! -e $WORK/all/${f##*/} ]]; then ln -s "$f" "$WORK/all/"; fi
  done
done
PATH="$WORK/all" run_check ok 'bitcoind next to cargo'
on_branch good

# The frontend is tested and built only at the commits that touch it, and a check that
# rewrites a tracked file does not stop the run.
git checkout -q -b frontend "$BASE"
echo '{"name": "x"}' >frontend/package.json && git commit -q -am 'frontend change'
FRONT=$(git rev-parse --short HEAD)
echo '# lock 2' >frontend/yarn.lock && git commit -q -am 'frontend lock'
LOCK=$(git rev-parse --short HEAD)
echo '// rust only' >>src/lib.rs && git commit -q -am 'rust only'
run_check ok 'frontend commits'
if [[ $(grep -c "^$FRONT yarn test --run$" "$YARN_LOG") != 1 \
  || $(grep -c "^$LOCK yarn build$" "$YARN_LOG") != 1 \
  || $(grep -c 'yarn test --run' "$YARN_LOG") != 2 \
  || $(grep -c 'yarn install --immutable' "$YARN_LOG") != 2 ]]; then
  echo "FAIL: the frontend was not checked at its two commits only:"
  sed 's/^/  /' "$YARN_LOG"
  FAILED=1
fi
on_branch frontend

# A check that fails after rewriting a tracked file leaves the tree as it was.
git checkout -q -b frontend-fails "$BASE"
echo '{"fail": true}' >frontend/package.json && git commit -q -am 'failing frontend'
run_check fail 'a failing frontend check'
on_branch frontend-fails

# A commit that removes the frontend has none left to check.
git checkout -q -b no-frontend "$BASE"
git rm -q -r frontend && git commit -q -m 'drop the frontend'
run_check ok 'a commit that removes the frontend'
[[ ! -s $YARN_LOG ]] || { echo "FAIL: yarn ran without a frontend"; FAILED=1; }

# Merge commits are left out.
git checkout -q -b side "$BASE"
echo '// side' >>src/lib.rs && git commit -q -am 'side'
git checkout -q -b merged "$BASE"
echo '// main' >>member/src/lib.rs && git commit -q -am 'main'
git merge -q --no-ff -m 'merge' side
run_check ok 'a range with a merge commit'
if grep -q "^=== $(git rev-parse --short HEAD)" "$WORK/out"; then
  echo "FAIL: the merge commit was checked"
  FAILED=1
fi

# A commit that changes the script itself does not change the run under way.
git checkout -q -b self "$BASE"
git rm -q scripts/test-each-commit.sh && git commit -q -m 'drop the script'
write_lib src/lib.rs 3 && git commit -q -am 'break the value'
BAD=$(git rev-parse --short HEAD)
git checkout -q "$BASE" -- scripts/test-each-commit.sh
write_lib src/lib.rs 2 && git commit -q -am 'bring the script back'
run_check fail 'a range that drops the script for a while' "$BAD"

# Local changes are refused, not lost.
git checkout -q good
echo '// local' >>src/lib.rs
run_check fail 'uncommitted changes' 'uncommitted'
grep -q '// local' src/lib.rs || { echo "FAIL: local change lost"; FAILED=1; }
git checkout -q -- src/lib.rs

if [[ $FAILED == 0 ]]; then echo "test-each-commit: all cases pass"; fi
exit $FAILED
