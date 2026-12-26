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
  `..`, so a later field is not a breaking change. `TransactionNotFound`
  carries the txid and the pasted output's vout, `HistoryUnavailable` its
  reason, and an input error the input it is about (`InputRef`). The variants
  a node failure will be reported with are in place: `Rpc`, `Transport`,
  `Auth`, `CookieUnreadable` (with `CookieProblem`), `NoCredentials`,
  `NodeBusy`, `Config`, `UnexpectedReply`, `Cancelled` and `Internal`.
  `Execution`, which nothing returned, is removed. `HistoryOf` is
  `non_exhaustive`.
- **Breaking** (`stealth-bitcoincore`): the gateway reports each node failure
  by its cause, where it was `EnvironmentUnavailable`: `Rpc` with the method and
  Core's code, `Transport` for no answer, `Auth` for a 401, `NodeBusy` for a
  node starting up (-28), a full work queue, a mempool still loading or a
  wallet still rescanning, `UnexpectedReply` for a reply that cannot be read,
  and `Cancelled` for a rescan aborted on the node. A missing transaction names
  its txid, and a pasted output's miss its vout.
- **Breaking** (`stealth-bitcoincore`): an RPC cookie that cannot be used is
  `CookieUnreadable`, with the problem and the file apart from the message,
  which leaves the path out; no credentials at all is `NoCredentials`. A
  cookie that cannot be read is told from a stopped node by a harmless call
  sent without it, and one that can no longer be read after the node answers
  401 is reported as the cookie problem. `stealth-api` names the file it could
  not read at startup, and `stealth-cli` the file it was given.

[Unreleased]: https://github.com/stealth-bitcoin/stealth/commits/main
