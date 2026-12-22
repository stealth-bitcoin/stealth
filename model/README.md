# stealth-model

The types shared by the Stealth crates: the report a scan returns (`Report`,
`Finding`, `Severity`, `VulnerabilityType`), the scan settings, the
configuration of the detectors, the errors, and the `BlockchainGateway` trait
through which the engine reads a wallet's history.

Most users do not depend on this crate directly: `stealth-engine` re-exports
its modules, so `stealth_engine::types::Report` is the same type as
`stealth_model::types::Report`. Depend on `stealth-model` alone to write a
gateway, or to read reports, without pulling in the detectors.

| Crate | What it is |
| --- | --- |
| [`stealth-model`](https://crates.io/crates/stealth-model) | these types |
| [`stealth-engine`](https://crates.io/crates/stealth-engine) | the detectors and the scan |
| [`stealth-bitcoincore`](https://crates.io/crates/stealth-bitcoincore) | a gateway backed by Bitcoin Core's RPC |
| [`stealth-cli`](https://crates.io/crates/stealth-cli) | a command-line scanner |
| [`stealth-api`](https://crates.io/crates/stealth-api) | an HTTP server for the web interface |

## Changes

Every release is listed in the [changelog](https://github.com/stealth-bitcoin/stealth/blob/main/CHANGELOG.md).

## License

MIT, see [LICENSE](https://github.com/stealth-bitcoin/stealth/blob/main/LICENSE).
