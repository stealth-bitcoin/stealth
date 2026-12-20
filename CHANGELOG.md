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
- **Breaking** (`stealth-model`, `stealth-bitcoincore`): `InvalidInput`
  replaces `DescriptorNormalization`. It covers a descriptor the node cannot
  parse, a multipath one it cannot expand, one with no address (`pk(KEY)`,
  `raw(...)`) and a hardened step after a public key, and names the input by
  kind and position. No error holds the text of a descriptor, which may hold a
  private key: every failure of a call that carries one leaves out the reply's
  body and serde's reading of it, and the gateway takes out of its message each
  span Bitcoin Core quotes, each run of 16 or more letters and digits (a key, or
  a public key derived from it), and each run of four or more characters
  shared with the call's input (in any case where the run holds a digit or a
  lower case letter before an upper case one), or gives a fixed sentence when
  nothing of the node's is left; a derived value that is not an address is
  never quoted, and no failure of a call of the scan's wallet quotes its reply.
  `stealth-cli` names a JSON file it cannot read by line and column, without
  its content.
- **Breaking** (`stealth-model`): messages no longer start with "environment
  unavailable: ", and an RPC error ends with Core's code, as in
  "(RPC error -18)". A failure Core repeats for each descriptor is said once.
- **Breaking** (`stealth-bitcoincore`): a `createwallet` disk error is the
  node's `Rpc` error, not `HistoryUnavailable`, so a UTXO scan fails on it
  instead of reporting without the address history; a wallet error names no
  path on the node. The cache wallet's calls are read as the scan wallet's: a
  node without wallet support, or a cache wallet in pruned blocks, is
  `HistoryUnavailable` on either path.
- **Breaking** (`stealth-api`): every error the API answers has the body
  `{"error": {"code", "message", ...}}` with a stable `code` per cause and its
  own status, listed in its readme: `bad_request` becomes `invalid_input` and
  `scan_failed` is gone; an unknown pasted transaction answers 404, an
  unreachable or busy node, an unreadable cookie or missing credentials
  (`scanner_not_configured`) 503; an unusable key 400; a rescan aborted on the
  node 409. A body the route cannot read answers the same object with
  `invalid_input`, named by line and column, where it was plain text quoting
  serde. Messages lose the "analysis failed: " prefix, and a panicking scan's
  500 no longer carries the panic's text. A failed job's `error` is that
  object instead of a string. A failure's `code` is its kind's
  `ErrorKind::name`, one vocabulary in the API and in the crates.
- `stealth-model`: `AnalysisError::kind` gives every error an `ErrorKind`, a
  closed set to match exhaustively; a new kind is a breaking release. Each kind
  has a stable name (`ErrorKind::name`), as do an input's kind and a history's
  reason.

### Fixed

- `stealth-bitcoincore`: a transaction whose version is 2^31 or more no longer
  fails the scan. Core prints the version unsigned; its bits are kept in the
  signed `DecodedTransaction::version`.

[Unreleased]: https://github.com/stealth-bitcoin/stealth/commits/main
