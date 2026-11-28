# stealth-engine

Finds privacy weaknesses in the on-chain history of a Bitcoin wallet.

An `AnalysisEngine` reads the wallet's history through a `BlockchainGateway`,
indexes it into a `TxGraph` and runs each detector over it. The result is a
`Report` that serialises to JSON. The gateway is a trait: the
[`stealth-bitcoincore`](https://crates.io/crates/stealth-bitcoincore) crate
implements it over Bitcoin Core's RPC, and the
[crate documentation](https://docs.rs/stealth-engine) shows a minimal scan
with a gateway kept in memory.

## Detected vulnerabilities

| #   | Vulnerability                           | Default severity |
| --- | --------------------------------------- | ---------------- |
| 1   | Address reuse, with the coins spent from the address | HIGH             |
| 2   | Common-input-ownership heuristic (CIOH) | HIGH – CRITICAL  |
| 3   | Dust UTXO reception                     | LOW – CRITICAL   |
| 4   | Dust spent alongside normal inputs      | MEDIUM – HIGH (MEDIUM only for possible ties in partial scans) |
| 5   | Identifiable change outputs             | LOW – MEDIUM (LOW only for a possible PayJoin received) |
| 6   | UTXOs born from consolidation txs       | MEDIUM           |
| 7   | Mixed script types in inputs            | HIGH             |
| 8   | Cross-origin cluster merge              | HIGH             |
| 9   | UTXO age / lookback-depth spread        | LOW              |
| 10  | Exchange-origin batch withdrawal        | MEDIUM           |
| 11  | Tainted UTXO merge                      | HIGH             |
| 12  | Behavioural fingerprinting              | MEDIUM           |
| 13  | Dust attack                             | CRITICAL         |
| 14  | Peel chain                              | HIGH – CRITICAL  |
| 15  | Deterministic input-output link         | HIGH             |
| 16  | Unnecessary input                       | MEDIUM           |
| 17  | Toxic change                            | LOW – HIGH (LOW only for a possible PayJoin received; MEDIUM only for possible ties in partial scans) |
| 18  | Many coins spent from one address       | HIGH; a MEDIUM warning below the finding cut |

## Prerequisites

- **Rust** >= 1.93.1
- **Bitcoin Core** (`bitcoind`) 29.0 for the tests, on your `PATH` or named by `BITCOIND_EXE`

### Installing Bitcoin Core

```bash
# macOS (Homebrew)
brew install bitcoin

# Ubuntu / Debian
sudo apt install bitcoind

# Or download from https://bitcoincore.org/en/download/
```

Verify it is available:

```bash
bitcoind --version
```

## Usage

```toml
[dependencies]
stealth-engine = "0.1"
stealth-bitcoincore = "0.1"
```

```rust,ignore
use stealth_bitcoincore::BitcoinCoreRpc;
use stealth_engine::engine::{AnalysisEngine, EngineSettings, ScanTarget};

// A node with RPC enabled; a descriptor scan imports into a watch-only wallet there.
let gateway = BitcoinCoreRpc::from_url(
    "http://127.0.0.1:8332",
    Some("user".to_owned()),
    Some("pass".to_owned()),
)?;
let engine = AnalysisEngine::new(&gateway, EngineSettings::default());
let report = engine.analyze(ScanTarget::Descriptor(
    "wpkh([fingerprint/84h/0h/0h]xpub.../0/*)".to_owned(),
))?;

for finding in &report.findings {
    println!("{}: {}", finding.severity, finding.vulnerability_type);
}
```

## Running the tests

The integration tests spin up a temporary `bitcoind` in regtest mode
(via [`corepc-node`](https://crates.io/crates/corepc-node)).
No external setup is required: just ensure `bitcoind` is on your `PATH`.

```bash
# Run all tests (unit + all regtest integration tests)
cargo test -p stealth-engine

# Run a single test with output
cargo test -p stealth-engine detect_address_reuse -- --nocapture
```

> **Note:** The integration tests create ephemeral regtest nodes that are
> automatically cleaned up. Each test takes a few seconds due to block mining.

### Detector-correctness harness

`tests/harness/` checks the detectors against random wallet stories. A story is
1 to 12 pieces (`ReceiveReused`, `Consolidate`, `PeelChain:3`, ...), each adding
transactions of known effect to an in-memory `WalletHistory` and recording what it
planted. The oracle then compares the report with the plan: a planted failure that
is missing, a finding no piece planted that the implication map does not explain,
or a warning that came out as a finding (or the reverse) fails the test. It runs in
memory, 512 stories per run, under `cargo test`.

```bash
# The property, the per-piece tests and the implication-map tests
cargo test -p stealth-engine --test harness

# More stories, or a fixed seed for the whole run
PROPTEST_CASES=20000 cargo test -p stealth-engine --test harness
PROPTEST_RNG_SEED=42 cargo test -p stealth-engine --test harness
```

On failure the property prints the shrunk story and its replay command, and
proptest records the case in `tests/harness/main.proptest-regressions`; commit
that file, so every later run replays the story before drawing new ones. No such
file exists yet: no failure has happened on this code; it appears with the first. To
replay a story by hand and print its report:

```bash
STEALTH_STORY='SpendDust,PeelChain:3' cargo test -p stealth-engine --test harness \
  replay_story_from_env -- --ignored --nocapture
```

#### The regtest tier

The same stories, pieces and oracle, as real transactions: `tests/harness/regtest.rs`
starts a throwaway regtest node, realises each story in two Core wallets (the
harness wallet, whose descriptors the engine then scans through the gateway, and
"others", who hold every address that is not the wallet's), funds every payer the
in-memory story knows nothing about from the miner, mines between levels of
confirmations so a coin's age holds, and judges the report with the oracle on the
translated ids. Under `cargo test` two short stories run on regtest; the tier
itself is an ignored test:

```bash
# Every piece alone, every piece once, then 40 random stories (about 1.5 s each)
cargo test -p stealth-engine --test harness regtest_tier -- --ignored --nocapture

# More random stories, a fixed seed, and a report file on failure
STEALTH_REGTEST_CASES=300 STEALTH_REGTEST_SEED=42 STEALTH_REPORT_DIR=/tmp/harness \
  cargo test -p stealth-engine --test harness regtest_tier -- --ignored --nocapture

# One story on regtest, with its report
STEALTH_STORY='DustAttack,SpendDust' cargo test -p stealth-engine --test harness \
  replay_story_on_regtest -- --ignored --nocapture
```

A failing story is shrunk by dropping pieces one at a time, and stories that fail
for one defect share a shrunk case. A piece the tier cannot build says why in
`Piece::regtest_skip` and stays out of its stories; today that is `ConflictedTx`: a
descriptor scan rescans the chain into a fresh watch-only wallet, and a conflicted
transaction is in no block. The fee rate a story plans for each send is the one habit
the tier does not judge: on regtest the fee is the difference of the amounts the pieces
chose and every send pays about the same over a similar size, so the rates align by
accident. The sends keep their planned rates and a BEHAVIORAL_FINGERPRINT made of the
fee rate alone is left out of the report before the oracle sees it (`regtest::judged`);
the habit stays judged in memory.

The tier does not pass on this code yet, for one piece: on a real node the transaction
of `DustAttackLowDiversity`, ten outputs to two addresses, six of them dust, reads as an
exchange batch withdrawal, an EXCHANGE_ORIGIN finding no piece planted. The piece passes
in memory, every failure of a run shrinks to it, and it holds until the exchange-batch
detector requires many distinct recipients.

#### The failure report

With `STEALTH_REPORT_DIR` set, a failed tier run writes `<dir>/<date>-regtest.md`
(`STEALTH_REPORT_DATE` names it; today's date by default) and prints the same text
without it. The report has the tier, the seed, the number of cases asked for and one
`## Failure n` section per failing story: the pieces in order, the shrunk story, the
findings the pieces planted, the findings the engine reported, the oracle's problems
and, under `### Replay`, the command that reruns the shrunk story. It ends with two
empty sections, `## Diagnosis` and `## Follow-up`, for whoever reads it to fill: which
detector (or which piece, implication row or regtest realisation) is wrong and where,
and what was done about it. A regtest-only failure whose story passes in memory
usually means the real node shows the detector something the in-memory story hides,
such as a resolvable payer. To replay a story on either tier,
`scripts/harness/replay.sh` runs the report's command:

```bash
scripts/harness/replay.sh regtest 'DustAttack,SpendDust'
scripts/harness/replay.sh memory 'DustAttack,SpendDust'
```

The tier's node keeps its data under the temp dir in `stealth-harness-<pid>-<n>`,
named by the test binary's pid. A run stopped by SIGTERM or SIGINT stops the node and
removes that directory before it exits, and every start sweeps the directories whose
pid is gone. On Linux the sweep also stops a node still running in one, so a run that
dies some other way leaves nothing behind for longer than the next start; elsewhere it
cannot tell that node from a process that took its pid, and leaves a directory whose pid
file names a live process.

The harness also carries the intended behaviour of four detectors, in five cases, as
tests that stay ignored until the detector catches up (`tests/harness/intended.rs`:
the age spread judged on the coins a spend merges, dormant coins reported when every
coin is old, a dust attack as its own finding, one fingerprint finding per signal, and
an address paid twice by one transaction counted as a reuse). Each has a guard
that holds today's behaviour and fails the day the detector changes, naming the test
to un-ignore and the piece to revisit, or to add where no piece plants the case yet.
The guards run under `cargo test`; the intended tests fail today and are run on purpose:

```bash
cargo test -p stealth-engine --test harness intended:: -- --ignored
```

To add a piece: add a variant to `Piece` in `tests/harness/pieces.rs`, list it in
`Piece::all()` and `name()`, and write its arm in `plant()`: build the transactions
with the `Builder` (`own`, `receive`, `spend`, `external_tx`, ...) and call
`b.expect(...)` for each finding or warning it must produce, with any `Check` on
the details. Pay non-round amounts, keep change above the toxic band and make sure
every input is needed, unless that is the point of the piece. If the piece
legitimately brings another finding along, add a row to `MAP` in
`tests/harness/implications.rs` with its justification and a `row_*` test in
`main.rs` showing the row is needed. `every_piece_alone_is_reported_exactly`
then covers the new piece and the property starts drawing it.

## Project structure

```
engine/
├── Cargo.toml
├── src/
│   ├── lib.rs        # crate root and re-exports
│   ├── engine.rs     # AnalysisEngine, the scan entry point
│   ├── graph.rs      # TxGraph, the indexed wallet history
│   └── detect/       # detectors by family; mod.rs holds detect_all()
└── tests/            # regtest integration tests and property tests
```

## Changes

Every release is listed in the [changelog](https://github.com/stealth-bitcoin/stealth/blob/main/CHANGELOG.md).

## License

[MIT](https://github.com/stealth-bitcoin/stealth/blob/main/LICENSE)
