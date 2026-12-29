# Changelog

Changes to the crates published from this repository: `stealth-model`,
`stealth-engine`, `stealth-bitcoincore`, `stealth-cli` and `stealth-api`.
They share one version number; each is published in dependency order when it
is ready. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) as the README
describes for 0.x releases.

## [Unreleased]

The first release on crates.io, to be published as 0.1.0. Minimum supported
Rust version: 1.93.1.

### Added

- `stealth-model`: the report, findings, scan settings, configuration, errors
  and the `BlockchainGateway` trait. It re-exports the `bitcoin` crate its
  types use (`stealth_model::bitcoin`).
- `stealth-engine`: `AnalysisEngine` and the privacy detectors listed in its
  readme, over descriptors, extended public keys or a list of UTXOs.
- `stealth-bitcoincore`: a `BlockchainGateway` backed by Bitcoin Core's
  JSON-RPC.
- `stealth-cli`: the `stealth-cli scan` command, with text and JSON output.
- `stealth-api`: the HTTP server the web interface uses.

### Changed

- **Breaking** (`stealth-model`): `AnalysisError` is `non_exhaustive`, and so
  is each of its variants, all struct variants: outside the crate an error is
  built with its constructor (`AnalysisError::rpc` and so on) and matched with
  `..`, so a later field is not a breaking change. A failure has a variant per
  cause instead of `EnvironmentUnavailable`: `Rpc` (with the method and Core's
  code), `Transport`, `Auth` (a 401), `CookieUnreadable` (the cookie's
  problem, its path kept out of the message), `NoCredentials`, `NodeBusy`
  (Core's -28 included), `Config`, `UnexpectedReply`, `Cancelled` (a rescan
  aborted on the node included) and `Internal`. `Execution` is removed.
  `TransactionNotFound` carries the txid and the pasted output's vout, and
  `HistoryUnavailable` its reason. An input error names its input by kind and
  position (`InputRef`). `HistoryOf` is `non_exhaustive`.
- **Breaking** (`stealth-model`, `stealth-bitcoincore`, `stealth-engine`): on a
  node without a synced txindex a confirmed transaction cannot be looked up,
  so a wallet transaction or a pasted output the node misses is
  `HistoryUnavailable` with the reason `NoTxindex`, or `Pruned` on a pruned
  node, which cannot run `-txindex` (`BlockchainGateway::pruned`, false by
  default, says so). With a synced txindex, a wallet transaction the node lists
  and cannot return is `WalletTransactionMissing`, and a pasted output's miss
  stays `TransactionNotFound`.
- **Breaking** (`stealth-model`, `stealth-bitcoincore`): no error holds the
  text of a descriptor, which may hold a private key. `DescriptorNormalization`
  names its input by kind and position (`InputRef`) with the node's reason.
  Every failure of a call that carries a descriptor leaves out the reply's body
  and serde's reading of it, and the gateway takes out of its message each span
  Bitcoin Core quotes, each run of 16 or more letters and digits (a key, or a
  public key derived from it), and each run of four or more characters shared
  with the call's input (in any case where the run holds a digit or a lower
  case letter before an upper case one), or gives a fixed sentence when nothing
  of the node's is left; a derived value that is not an address is never
  quoted, and no failure of a call of the scan's wallet quotes its reply.
  `stealth-cli` names a JSON file it cannot read by line and column, without
  its content.

### Fixed

- `stealth-bitcoincore`: a transaction whose version is 2^31 or more no longer
  fails the scan. Core prints the version unsigned; its bits are kept in the
  signed `DecodedTransaction::version`.

[Unreleased]: https://github.com/stealth-bitcoin/stealth/commits/main
