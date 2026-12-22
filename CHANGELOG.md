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
  and the `BlockchainGateway` trait.
- `stealth-engine`: `AnalysisEngine` and the privacy detectors listed in its
  readme, over descriptors, extended public keys or a list of UTXOs.
- `stealth-bitcoincore`: a `BlockchainGateway` backed by Bitcoin Core's
  JSON-RPC.
- `stealth-cli`: the `stealth-cli scan` command, with text and JSON output.
- `stealth-api`: the HTTP server the web interface uses.

[Unreleased]: https://github.com/stealth-bitcoin/stealth/commits/main
