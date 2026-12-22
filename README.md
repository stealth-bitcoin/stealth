# Stealth

A privacy auditing tool for Bitcoin wallets.

Stealth analyzes wallet behavior using real-world blockchain heuristics and surfaces privacy risks that are often invisible to users.

## Why this matters

Bitcoin users often unknowingly leak sensitive information through common transaction patterns such as address reuse, input clustering, and change detection.

These leaks can:

- Expose wallet balances
- Link identities across transactions
- Reveal behavioral patterns over time
- Compromise the privacy of activists, journalists, and everyday users

While these heuristics are widely used in blockchain analysis, they are rarely accessible to the users themselves.

**Stealth makes these risks visible.**

Stealth aims to become a foundational privacy auditing layer for Bitcoin wallets and tools. By making privacy risks understandable and actionable, it helps users take control of their on-chain footprint before those leaks become irreversible.

## Status

Stealth is currently transitioning from a controlled regtest environment to real-world mainnet support.

The immediate focus is enabling analysis of real wallet data using a local Bitcoin node.

Stealth ships a Rust workspace with:

- `stealth-engine` (analysis engine)
- `stealth-model` (domain model types and interfaces)
- `stealth-api` (http api)
- `stealth-cli` (command-line interface)
- `stealth-bitcoincore` (Bitcoin Core RPC gateway adapter)

## Project Direction

Stealth is evolving into a modular privacy heuristics engine for Bitcoin.

The long-term goal is to:

- Provide a reusable analysis engine for wallet developers
- Integrate with tools like Bitcoin wallets and node-based clients
- Enable privacy-preserving analysis using a local Bitcoin node

The project is also moving towards a Rust-based core for performance and portability.

## What it does

Stealth takes a Bitcoin wallet descriptor as input and analyzes its transaction history (initially in controlled environments, moving towards full mainnet support).

The report includes:

- `findings`: confirmed privacy leaks
- `warnings`: potential risks or patterns
- Severity levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- Structured evidence for each issue

Stealth is designed to work with real wallet data and highlight privacy risks based on observed on-chain behavior.

## Example risks detected

Stealth identifies real-world privacy issues such as:

- **Address reuse** → links transactions and balances
- **Common Input Ownership (CIOH)** → links multiple addresses to the same entity
- **Change detection** → reveals wallet structure
- **Dust attacks and spending patterns** → cluster linking
- **Script type mixing** → strong wallet fingerprinting
- **UTXO consolidation** → merges previously separate histories
- **Behavioral fingerprinting** → consistent transaction patterns over time

## Detection taxonomy

Stealth's source-of-truth detectors are in:

```
engine/src/detect/
```

The report model and type names are defined in:

```
model/src/types.rs
```

### Severity levels

| Level      | Meaning                                                           |
| ---------- | ----------------------------------------------------------------- |
| `LOW`      | Weak or contextual signal; monitor behavior                       |
| `MEDIUM`   | Meaningful privacy leakage under common heuristics                |
| `HIGH`     | Strong linkage/fingerprinting risk                                |
| `CRITICAL` | Very strong deanonymization signal requiring immediate mitigation |

## Vulnerabilities detected

Stealth currently runs **17 detectors** in `stealth-engine`.

| #   | Type                     | Default severity | What it indicates                                      |
| --- | ------------------------ | ---------------- | ------------------------------------------------------ |
| 1   | `ADDRESS_REUSE`          | HIGH             | Same receive address used across multiple transactions, with the number of coins spent from it, each spend normally signed with the address's key or keys (one key for P2PKH and P2WPKH): exact in a descriptor scan whose history holds the parents of every transaction of yours and the spend of every coin of yours no longer unspent, and whose wallet used no address past the range the scan derives (Core notices such use only up to its keypool lookahead, 1000 by default, beyond the highest index it saw paid, so a larger jump is not seen); otherwise, as in a UTXO scan, at least that many |
| 2   | `CIOH`                   | HIGH - CRITICAL  | Multi-input ownership linkage                          |
| 3   | `DUST`                   | LOW - CRITICAL   | Dust outputs received/spent (escalated to CRITICAL when the parent matches a dust-attack pattern; LOW when the parent spends a non-dust coin the scan knows is yours, so the coin is your small change; dust moved on its own keeps the origin of the dust it came from; a CoinJoin-shaped parent's small output stays received dust, unless it is your odd output of a round you put a normal coin into, which is your change) |
| 4   | `DUST_SPENDING`          | MEDIUM - HIGH (MEDIUM only for possible ties in partial scans) | Dust merged with normal inputs |
| 5   | `CHANGE_DETECTION`       | LOW - MEDIUM (LOW only for a possible PayJoin received) | Identifiable change output patterns |
| 6   | `CONSOLIDATION`          | MEDIUM           | Consolidation transactions linking clusters            |
| 7   | `SCRIPT_TYPE_MIXING`     | HIGH             | Mixed script types that fingerprint wallet behavior    |
| 8   | `CLUSTER_MERGE`          | HIGH             | Previously separate clusters merged on-chain           |
| 9   | `UTXO_AGE_SPREAD`        | LOW              | Broad age spread revealing timing behavior             |
| 10  | `EXCHANGE_ORIGIN`        | MEDIUM           | Signals typical of exchange batch withdrawals          |
| 11  | `TAINTED_UTXO_MERGE`     | HIGH             | Tainted and clean inputs merged                        |
| 12  | `BEHAVIORAL_FINGERPRINT` | MEDIUM           | Repeating transaction patterns                         |
| 13  | `PEEL_CHAIN`             | HIGH - CRITICAL  | Repeated peeling flow across hops                      |
| 14  | `DETERMINISTIC_LINK`     | HIGH             | Deterministic input-output mapping                     |
| 15  | `UNNECESSARY_INPUT`      | MEDIUM           | Extra inputs increasing CIOH exposure                  |
| 16  | `TOXIC_CHANGE`           | LOW - HIGH (LOW only for a possible PayJoin received; MEDIUM only for possible ties in partial scans) | Toxic change consolidation patterns |
| 17  | `MANY_SIGNED_INPUTS`     | HIGH (MEDIUM, as a warning, below the finding cut) | Many coins spent from one address of yours, each spend normally signed with the address's key or keys, and for a key hash address (P2PKH, P2WPKH) each one signed under the same key. The count measures exposure: each signature under one key is one more sample for anyone trying to recover that key from a flaw in the device or app that signed. If the signer gives away 8 bits of the secret number each signature uses (its nonce), 32 signatures are enough in theory; if 6 bits, 43 (256 divided by the bits). Published attacks needed more, and a worse flaw needs fewer: a study ([Harvesting Private Keys at Internet Scale](https://arxiv.org/abs/2612.18307)) found keys whose nonces had a 6-bit zero suffix "recoverable from about 52 signatures each". The warning cut of 32 and the finding cut of 43 are Stealth's choice, taken from those counts (`many_signed_warning_min` and `many_signed_finding_min` in `DetectorThresholds`, carried in the finding's details). A sound signer gives away nothing at any count, but such flaws have come to light only after the signatures were on the chain, and Stealth cannot tell which device or app signed. The count alone does not show that a key leaked; the fewer signatures a key has made, the less any flaw can cost. A warning leads with stopping the reuse; a finding leads with moving the account's coins to addresses whose keys have not signed before, a new seed or at least another account, since another script type of the same key keeps the count going. The coin count is exact under the same conditions as in finding 1, and otherwise a floor, at least that many, so such a scan may miss an address |

A CoinJoin round is recognised by its shape: at least three outputs of one value, at least
as many distinct input addresses as those equal outputs (every party brings a coin; a batch
withdrawal pays many people from a few), and at least two input addresses not yours (three
in a partial scan, where an unrecognised input may still be yours, so a partial scan misses
the smallest JoinMarket round of a taker and two makers). When none of the inputs
is yours, or in any partial scan, the outputs must look like a round's too: at least half of them at values two or
more outputs share, and not the batch-withdrawal shape of a single shared value plus a
single other output. A partial scan can still take your own payout from addresses it does
not know for a round when its outputs have that shape, for example equal payouts with two or
more change outputs. A round where most inputs are yours (several of your mixing clients with a single outside
address, say) is not recognised, since it needs two input addresses that are not yours.
Some exchange batches can still pass, and then lose `EXCHANGE_ORIGIN`, unless you label the tx as an exchange withdrawal: the label wins over the shape.
A round's inputs belong to different people, so `CIOH`, `CLUSTER_MERGE`, `CONSOLIDATION`,
`SCRIPT_TYPE_MIXING`, `UNNECESSARY_INPUT`, `DUST_SPENDING`, `EXCHANGE_ORIGIN` and
`BEHAVIORAL_FINGERPRINT` leave it out. `TAINTED_UTXO_MERGE` reports only a tainted coin of
yours put into the round, never other people's coins as your clean inputs. An output of yours is a mixed coin when someone else's output pays the same
value; any other output of yours is change. `CHANGE_DETECTION` reports it when you have an
input above the dust threshold in the round, and says which of your input addresses it ties
together when you brought coins from two or more: together they paid for that change, so it
links them even though `CIOH` is silent. `TOXIC_CHANGE` reports it, under the same input
condition, once it is merged with a larger coin, if it is within the toxic change band (546
to 10,000 sats by default).

In a transaction you spent from where some other input is not in the scan and that is not a
CoinJoin round (the round rules above come first), Stealth looks at your balance in it: the
sum of your outputs minus the sum of your inputs. You look like the receiver of a PayJoin,
who adds a coin to the payment, when you get back more than you put in by more than the
transaction's fee, every input is known, and none of your outputs pays the same value as
another party's (that is a mix, such as a two-party join). A gain within the fee is what a
counterparty paying the fee, or a mix maker's fee, leaves. Stealth cannot prove the other
inputs are not yours: they may be coins of another account, script type or wallet you did
not scan, or past the derivation range, and then the transaction is your own spend and its
change leaks. So it never hides the finding. `CHANGE_DETECTION`, `TOXIC_CHANGE`, the
own-change origin of `DUST` and the change line of `ADDRESS_REUSE` stay, and each says that
if those inputs are not yours, this is a PayJoin you received and the output is the payment,
not change. `CHANGE_DETECTION` and `TOXIC_CHANGE` drop to LOW for it (own-change `DUST` is
LOW already), and `ADDRESS_REUSE` adds the advice to receive each PayJoin at a fresh address.
When you put in more than you got back, you paid or mixed, and change sent back to the
address you spent from is reported as before. PayJoins between other people are not looked
for.

### Warning types

| Type            | Typical severity | Meaning                                         |
| --------------- | ---------------- | ----------------------------------------------- |
| `DORMANT_UTXOS` | LOW              | Dormant/hoarded UTXO behavior                   |
| `DIRECT_TAINT`  | HIGH             | Funds directly received from known risky source |
| `DETERMINISTIC_LINK` | LOW              | Low ambiguity (input→output mapping largely guessable) without a fully deterministic link |
| `MANY_SIGNED_INPUTS` | MEDIUM           | Coins spent from an address of yours at or above the warning cut and below the finding cut; see finding 17 |

## How to use the frontend

1. Run and open the application
2. Paste a wallet descriptor (`wpkh(...)`, `tr(...)`, etc.); a multipath one such as `wpkh(xpub.../<0;1>/*)` covers both its receive and change chains
3. Click **Analyze**
4. Review:
   - Findings and warnings
   - Severity levels
   - Structured explanations

## Roadmap

### Short term

- [ ] Rewrite the analysis engine in Rust, replacing the current multi-language implementation
- [ ] Add support for analyzing real wallet data using a local Bitcoin node (mainnet)

### Medium term

- [ ] Enable integration with wallet ecosystems (e.g. BDK-based wallets)
- [ ] Expose the analysis engine as a reusable library

### Long term

- [ ] Enable external clients (e.g. wallets, tools like am-i-exposed)
- [ ] Integrate with Floresta

## Ecosystem

_Last updated: 2026-10-27_

Stealth is meant to be used by other tools as much as on its own. Where each integration thread stands:

- **BDK (Bitcoin Dev Kit)** — [bitcoindevkit/bdk_wallet#429](https://github.com/bitcoindevkit/bdk_wallet/issues/429): the direction agreed with the BDK maintainers is an external crate that depends on `bdk_wallet`, not a change to BDK itself. Planned once the engine's library API settles (see Roadmap).
- **am-i-exposed** ([Copexit](https://github.com/Copexit)) — [#7](https://github.com/stealth-bitcoin/stealth/issues/7): proposal to use Stealth as the analysis backend behind their client. Open; `stealth-api` is the integration point.
- **Self-hosted node packages** — [#4](https://github.com/stealth-bitcoin/stealth/issues/4): request for Umbrel and Start9 packaging. Stealth already runs against a local Bitcoin Core node, which is the model those platforms expect; packaging comes after the mainnet work.
- **Freedom Tech Friday** — [episode](https://x.com/i/broadcasts/1mxPaLdXZMZKN) on Stealth's approach to privacy analysis.

Related work: [verso](https://github.com/aljazceru/verso), a wallet privacy tool built on `bdk_wallet`, which the BDK maintainers pointed to in the discussion above.

## Installation

### Prerequisites

| Dependency     | Version                          | Purpose           |
| -------------- | -------------------------------- | ----------------- |
| Bitcoin Core   | ≥ 28 recommended; 29.0 for tests | Local node, tests |
| Rust toolchain | ≥ 1.93.1                         | CLI + engine      |
| Node.js + Yarn | 24 + 4                           | Frontend          |

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup.

Bitcoin Core 28 or later is recommended for running Stealth: from 28.0 on,
`listtransactions` reports `mempoolconflicts`, which lets Stealth tell a
transaction replaced in the mempool (an unmined fee bump, a double spend) from
one the node merely does not have; on an older node such a transaction is
listed as unavailable instead. No minimum is enforced below 28, and older
versions are untested. The integration tests and CI use 29.0.

### 1. Clone the repository

```bash
git clone https://github.com/stealth-bitcoin/stealth.git
cd stealth
cargo build
```

### 2. Configure Bitcoin Core RPC (regtest)

Copy `bitcoin.conf.example` to `bitcoin.conf` and edit the credentials if needed.

```bash
cp bitcoin.conf.example bitcoin.conf
```

### 3. Set up regtest (starts node, creates wallet, mines blocks)

It needs both `bitcoind` and `bitcoin-cli` on your `PATH`.

```bash
./scripts/setup.sh
```

Use `./scripts/setup.sh --fresh` to wipe the chain and start from genesis. When you are done,
stop the node it started:

```bash
bitcoin-cli -datadir=.bitcoin-regtest -conf="$PWD/bitcoin.conf" -regtest stop
```

### 4. Start the API

```bash
cargo run --bin stealth-api
```

It listens on `127.0.0.1:20899` by default; `STEALTH_API_BIND` changes the address.

`stealth-api` auto-detects common local RPC ports and can use credentials from `bitcoin.conf`, cookie file, or env vars.

### 5. Scan (in another terminal)

```bash
curl -s 'http://localhost:20899/api/wallet/scan' \
    -H 'content-type: application/json' \
    -d '{"descriptor":"<descriptor from setup.sh output>"}' | jq
```

### 6. Alternative: CLI scan

```bash
printf 'rpcpassword: '; IFS= read -rs STEALTH_RPC_PASS; echo; export STEALTH_RPC_PASS
cargo run --bin stealth-cli -- scan \
  --descriptor '<descriptor from setup.sh output>' \
  --rpc-url http://127.0.0.1:18443 \
  --rpc-user '<rpcuser from bitcoin.conf>' \
  --format text
```

The first line reads the `rpcpassword` from `bitcoin.conf` without showing it or keeping it in the shell history; `bitcoin.conf.example` sets the user `localuser` and the password `localpass`. Without an `rpcpassword` for regtest, Core writes a cookie instead, and `./scripts/setup.sh` prints the command with `--rpc-cookie`.

### 7. Start frontend

The frontend needs Yarn 4 (see [CONTRIBUTING.md](CONTRIBUTING.md#setup)). With a
system-wide Node, `corepack enable` may need `sudo`; with nvm, or to choose where its shims
go, use `corepack enable --install-directory <a directory on your PATH>`.

```bash
corepack enable && corepack prepare yarn@4.9.1 --activate
cd frontend
yarn install
yarn dev
```

Vite picks its own port and proxies `/api` to `http://localhost:20899`
(`frontend/vite.config.js`); an API on another port needs that target changed too.

## Analyzing a real (mainnet) wallet

The steps above set up regtest. To point Stealth at a real wallet on mainnet,
see [docs/analyzing-a-real-wallet.md](docs/analyzing-a-real-wallet.md): node
requirements (including `blockfilterindex=1` for fast rescans), how to export
your wallet's public key, and what the analysis does and does not cover.
It also explains the 5,000-transaction limit on the history a scan loads
unasked, and Bitcoin Core's advice on `MALLOC_ARENA_MAX` and `dbcache` for a
node used for scanning.

## Project structure

```
stealth/
├── Cargo.toml              # Rust workspace definition
├── engine/                 # stealth-engine (detectors + graph + report model)
│   ├── src/
│   │   ├── detect/         # privacy detectors, one module per family
│   │   ├── engine.rs       # AnalysisEngine entry point
│   │   ├── graph.rs        # Transaction graph builder
│   │   └── lib.rs          # Crate root and re-exports
│   └── tests/
│       └── integration.rs  # Regtest integration tests
├── model/                  # stealth-model (domain model types and interfaces)
├── bitcoincore/            # Bitcoin Core gateway implementation crate
├── frontend/              # React + Vite UI
│   └── src/
│       ├── components/    # FindingCard, VulnerabilityBadge
│       ├── screens/       # InputScreen, LoadingScreen, ReportScreen
│       └── services/      # walletService.js (API client)
├── api/                   # stealth-api (Axum HTTP layer)
│   ├── src/
│   └── tests/
├── cli/                   # stealth-cli
├── scripts/               # Development helper scripts (setup.sh)
└── target/                # Cargo build outputs
```

### Test Coverage

Stealth test coverage includes end-to-end api tests, integration tests using bitcoind regtest in core/ and additional unit tests.

You may run tests with:

```bash
cargo test
```

## Versions and Rust

The crates are at 0.x: between two 0.x minor releases the public API of any
crate may change. Following Cargo's reading of Semantic Versioning, a release
that breaks the API raises the minor number (0.1 to 0.2) and a patch release
(0.1.0 to 0.1.1) never does, so a dependency written as `"0.1"` takes fixes
and no breaking change. Every release is listed in [CHANGELOG.md](CHANGELOG.md).

The minimum supported Rust version is 1.93.1, set in `rust-version` for every
crate, and CI checks that the workspace builds with it. It was not lowered for
the first release, because no older compiler has been tried. Raising it counts
as a breaking change and comes in a minor release, with a line in the changelog.

## Privacy notice

Stealth follows a local-first approach.

It is designed to run on top of a user's own Bitcoin node, avoiding the need to share sensitive wallet data with third-party services or external APIs.

This ensures that wallet analysis can be performed without leaking addresses, descriptors, or behavioral patterns.
