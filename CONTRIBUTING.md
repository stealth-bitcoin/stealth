# Contributing to Stealth

Stealth is open to contributions from anyone. The process follows the practice of Bitcoin
Core and rust-bitcoin: small, focused changes, a clean commit history, and open peer review.
See [GOVERNANCE.md](GOVERNANCE.md) for how decisions are made.

## Proposing a change

Look at the open issues and pull requests to see what is already being worked on. Before
starting something large, open an issue so the approach can be agreed before you spend time
on it.

Stealth is a local-first tool that audits a wallet against the user's own Bitcoin Core node.
Changes that add a dependency on an external service, or send wallet data anywhere else, are
generally not a good fit.

## Workflow

1. Fork the repository and create a topic branch from `main`.
2. Keep each pull request to one concern. A large change is split into a series of pull
   requests that each stand alone, for example a refactor first and the behaviour change
   after it; each says which one it builds on.
3. Make sure formatting, lints and tests pass (see below), then open the pull request
   against `main`.

## Commits

- Each commit is one logical change. It builds and passes the tests on its own, so the
  history stays bisectable. Do not mix formatting or code moves with behaviour changes.
- A test that pins a fix goes in the same commit as the fix, so no commit has a failing
  test.
- The subject has the form `area: subject`, where the area is the part touched: `engine`,
  `detect`, `bitcoincore`, `api`, `cli`, `model`, `frontend`, `report`, `harness`, `build`,
  `ci`, `doc`, `test` or `scripts`. `doc` is the Markdown documentation (README.md,
  CONTRIBUTING.md, the crate READMEs and `docs/`) and `scripts` the development helper
  scripts in `scripts/`. Several areas are separated by commas (`api, cli: ...`). After the
  colon, lower case and imperative mood ("add", not "added"), no final period, about 50
  characters and at most 72.
- Older commits use `type(scope): subject` or `type: subject` (such as `docs:` or `feat:`);
  new commits use the areas above.
- After a blank line, the body is wrapped at 72 columns and explains why the change is
  needed, plus anything a reviewer cannot see in the diff. Leave it out when the subject says
  everything.

```
engine: skip coinbase inputs in change detection

A coinbase input has no previous output, so the change heuristic read
its value as zero and flagged the real change as a round payment.
```

`scripts/lint-commits.sh` checks these rules on the commits your branch adds, never on older
history (`upstream` is the main repository, added as in the next section). A body line may
run past 72 columns only for a URL, indented code or a trailer such as `Co-authored-by:`.

```bash
./scripts/lint-commits.sh upstream/main..HEAD
```

To run it on every push, enable the repository's `pre-push` hook once in your clone (it then
takes the place of the hooks in `.git/hooks`). It checks the commits being pushed that no
remote-tracking branch has yet:

```bash
git config core.hooksPath scripts/hooks
```

CI runs the same check on the commits of every pull request.

## Review changes and squashing

The branch always shows the final history: no "address review" or `fixup!` commits are left
on it. After each review round, squash the fixes into the commits they belong to and
force-push. One way, without moving the base:

```bash
git remote add upstream https://github.com/stealth-bitcoin/stealth.git   # once
git fetch upstream
git commit --fixup=<sha>
git rebase -i --autosquash $(git merge-base HEAD upstream/main)
git push --force-with-lease
```

Rebase onto `upstream/main` only when a reviewer asks or a conflict needs it, and say so in
the pull request. Reviewers compare the two versions with `git range-diff`:

```bash
git range-diff <old-base>..<old-head> <new-base>..<new-head>
git range-diff <old-head>...<new-head>    # when the base did not move
```

The old and new ids are in the force-push entry GitHub shows on the pull request; locally,
`git reflog` lists them, and `@{1}` names the branch before its last update.

## Pull request description

Keep it short: what was wrong or missing, what the pull request does and what it leaves out,
and how to test it, with one or two concrete steps. Long lists of cases belong in the commit
bodies or the docs, not in the description.

## Review

Anyone can review, and reviews from new contributors are welcome. Comment on the concept
before the details. Use the conventions of Bitcoin Core:

- `Concept ACK`: you agree with the goal.
- `utACK <commit>`: you reviewed the code at that commit but did not run it.
- `tested ACK <commit>`: you reviewed and ran it; say what you tested.
- `NACK`: you object, with the reason. A NACK without a reason carries no weight.

Name the head commit you reviewed, so later pushes are easy to compare. The maintainer merges
a pull request once it has been reviewed, its review comments are resolved and CI passes. As
in Bitcoin Core, it is merged with a merge commit, so the reviewed commits land as they are
rather than squashed into one.

## Setup

- [Rust](https://rustup.rs/) stable, 1.93.1 or later
- [Bitcoin Core](https://bitcoincore.org/): 29.0 for the integration tests, as in CI. To run
  Stealth, 28 or later is recommended: before 28.0 a transaction replaced in the mempool
  cannot be told from one the node does not have. No minimum is enforced below 28, and older
  versions are untested. `scripts/setup.sh` needs both `bitcoind` and `bitcoin-cli` on your
  `PATH`.
- Node.js 24 and Yarn 4, for the frontend:
  `corepack enable && corepack prepare yarn@4.9.1 --activate`. `corepack enable` writes its
  shims next to the `node` binary, which may need `sudo` for a system-wide Node and lands in
  the version manager's folder for one managed by nvm; to choose the place, use
  `corepack enable --install-directory <a directory on your PATH>`.

From the repository root:

```bash
cargo build --workspace
./scripts/setup.sh           # regtest node with a funded wallet; --fresh starts from genesis
cargo run --bin stealth-api
cd frontend && yarn install && yarn dev   # in a second terminal
```

The API listens on `127.0.0.1:20899` unless `STEALTH_API_BIND` says otherwise. The Vite dev
server picks its own port and proxies `/api` to `http://localhost:20899`
(`frontend/vite.config.js`), so an API on another port needs that target changed too. To stop
the regtest node that `scripts/setup.sh` started:

```bash
bitcoin-cli -datadir=.bitcoin-regtest -conf="$PWD/bitcoin.conf" -regtest stop
```

## Code style

- `cargo fmt --all --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass; CI
  checks both. The rules are in `rustfmt.toml` (100 columns, 4 spaces).
- No `unwrap()` or `expect()` in production code; return or handle the error. Tests may use
  them.
- Use `bitcoin` crate types (`Txid`, `Address`, `Amount`) instead of raw strings and floats.
- Borrow instead of `.clone()` when you only read, and prefer generics over `dyn` when the
  type is known at compile time.
- Keep thresholds in `DetectorThresholds`, not hardcoded.
- Frontend: plain JavaScript and React. Global styles stay in `frontend/src/App.css` and
  `frontend/src/fonts.css`; components use CSS Modules (`*.module.css`). No TypeScript and no
  Tailwind. Use `yarn`, not npm.

## Testing

```bash
cargo test --workspace
cd frontend && yarn test
```

Every change comes with tests, and every detector is covered by integration tests. The
integration tests start their own `bitcoind` in regtest mode through `corepc-node`, which
does not download it: `bitcoind` must be on your `PATH`, or `BITCOIND_EXE` must point to it.
Each test that runs in parallel starts its own node, or two, under `$TMPDIR`, at about 20 MB
each, so 16 tests at once need a few hundred MB free there. On a small tmpfs, run fewer at
once:

```bash
cargo test --workspace -- --test-threads=2
```

`api/tests/isolation.rs` fails any `Command::new` in the api, cli and engine tests that does not
go through `common::isolated` or `common::command_in`, so a test never reads the machine's
`HOME`, working directory or environment. Both helpers exist in the api and cli crates; the
harness has its own `common::command_in`, for the shell its sweep tests start. The one exception
is a `bitcoind` started with its own `-datadir=`.

Debug and test builds carry line tables only (`[profile.dev]` in the root `Cargo.toml`), which
keeps backtraces readable and the test binaries small. For a debugger session,
`CARGO_PROFILE_DEV_DEBUG=2 cargo test --no-run` rebuilds with full debug info into a separate
set of artifacts.

Each commit must build and pass on its own. `scripts/test-each-commit.sh` checks out every
commit your branch adds, oldest first, and runs fmt, clippy and `cargo test --workspace` at
each, plus the frontend's tests and build where the commit touches `frontend/`. It hides
`bitcoind` from the tests, so the ones that need a node stop at once and are left to the full
run on the head; every other test runs at each commit. It needs a clean work tree:

```bash
./scripts/test-each-commit.sh upstream/main
```

## Signed commits

Signing your commits with GPG or SSH is recommended. The maintainer signs every commit;
merges are made through GitHub.

## Security issues

Do not open a public issue for a vulnerability, especially one that could expose a user's
wallet or node. Report it privately to the maintainer by email at lordbabuino@protonmail.com
(other contacts are listed in [GOVERNANCE.md](GOVERNANCE.md)).

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
