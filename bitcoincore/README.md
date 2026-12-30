# stealth-bitcoincore

`stealth-bitcoincore` is the Bitcoin Core JSON-RPC gateway implementation for
[`stealth-engine`](https://crates.io/crates/stealth-engine).

It implements `stealth_engine::gateway::BlockchainGateway` and is used by both:

- `stealth-cli` (terminal scans)
- `stealth-api` (HTTP scans)

## What it does

This crate wraps the Bitcoin Core RPC surface needed by the analysis engine:

- descriptor normalization and derivation
- descriptor import into temporary watch-only wallets
- wallet history + UTXO retrieval
- raw transaction expansion (including ancestry walk)

The output is converted into `stealth-engine` gateway types (`WalletHistory`,
`DecodedTransaction`, `Utxo`, etc), so the engine can run detectors without
knowing anything about RPC transport details.

## Authentication and configuration

The gateway supports:

- RPC user/password
- Bitcoin Core cookie auth

`BitcoinCoreRpc::from_url(...)` does not auto-discover cookie files. If you
want internal cookie lookup, construct with `BitcoinCoreConfig` and set
`datadir`.

### 1) Build from URL (used by API/CLI)

```rust
use stealth_bitcoincore::BitcoinCoreRpc;

let gateway = BitcoinCoreRpc::from_url(
    "http://127.0.0.1:18443",
    Some("rpcuser".to_owned()),
    Some("rpcpassword".to_owned()),
)?;
# let _ = gateway;
# Ok::<(), stealth_model::error::AnalysisError>(())
```

Pass explicit credentials (or parse a cookie file yourself and pass those
values here).

### 2) Build from INI file

```ini
[bitcoin]
network=regtest
datadir=/home/user/.bitcoin
rpchost=127.0.0.1
rpcport=18443
rpcuser=rpcuser
rpcpassword=rpcpassword
```

```rust
use stealth_bitcoincore::{BitcoinCoreConfig, BitcoinCoreRpc};

let config = BitcoinCoreConfig::from_ini_file("stealth.ini")?;
let gateway = BitcoinCoreRpc::new(config)?;
# let _ = gateway;
# Ok::<(), stealth_model::error::AnalysisError>(())
```

Config defaults:

- `network`: `regtest`
- `rpchost`: `127.0.0.1`
- `rpcport`: inferred from network (`8332` mainnet, `18332` testnet, `38332` signet, `18443` regtest)
- `datadir`: optional (required for cookie fallback)

Cookie lookup:

- mainnet: `<datadir>/.cookie`
- other networks: `<datadir>/<network>/.cookie`, then `<datadir>/.cookie`

## Using with the analysis engine

```rust,ignore
use stealth_bitcoincore::BitcoinCoreRpc;
use stealth_engine::engine::{AnalysisEngine, EngineSettings, ScanTarget};

let gateway = BitcoinCoreRpc::from_url(
    "http://127.0.0.1:18443",
    Some("rpcuser".to_owned()),
    Some("rpcpassword".to_owned()),
)?;

let engine = AnalysisEngine::new(&gateway, EngineSettings::default());
let report = engine.analyze(ScanTarget::Descriptor(
    "wpkh([f23f9fd2/84h/1h/0h]tpub.../0/*)".to_owned(),
))?;

println!("clean: {}", report.summary.clean);
# Ok::<(), stealth_model::error::AnalysisError>(())
```

## RPC methods used

| Gateway behavior | Bitcoin Core RPC |
| --- | --- |
| Descriptor normalization | `getdescriptorinfo` |
| Address derivation | `deriveaddresses` |
| Temporary wallet creation | `createwallet` |
| Descriptor import | `importdescriptors` |
| Wallet tx list | `listtransactions` |
| UTXO list | `listunspent` |
| Raw tx decode/history expansion | `getrawtransaction` (verbose) |
| Wallet descriptor listing | `listdescriptors` |
| Wallet cleanup | `unloadwallet` |

## Notes

- Descriptor scans create a temporary wallet named `_stealth_scan_<timestamp_ms>`
  and unload it after collection.
- Gateway failures are surfaced as an `AnalysisError` variant per cause:
  `Rpc { method, context, code, message }` keeps Bitcoin Core's JSON-RPC
  error code, `Transport` is a node that never answered, `Auth` a 401,
  `CookieUnreadable` a cookie file that cannot be used (no request is sent
  with it), `NoCredentials` no credentials at all, `RpcForbidden` a 403,
  `NodeBusy` a node starting up (-28), a full work queue, a mempool still
  loading or a wallet still rescanning (-4), with Core's code in its
  `rpc_code`, `UnexpectedReply` a reply that cannot be read, `Config` a node
  URL or config file that cannot be used, `Internal` a failure on this
  machine, and `InvalidInput` a descriptor the node cannot parse or derive (a
  hardened step after a public key, or one with no address).
  `getrawtransaction`'s -5 stays `TransactionNotFound`, except for a
  confirmed transaction the wallet lists and the node then cannot return:
  `WalletTransactionMissing` with a synced txindex, `HistoryUnavailable`
  without one, as a node without `-txindex` cannot look a confirmed
  transaction up: its reason is `Pruned` on a pruned node, which cannot run
  `-txindex`, and `NoTxindex` on any other. A rescan aborted on the node is
  `Cancelled`. `createwallet` is `HistoryUnavailable` only for a node without
  wallet RPCs or built without descriptor wallets; its other -4 answers (a
  database or disk error) stay `Rpc`, without the node's paths. Messages name
  the call and never carry the credentials, a cookie path or the text of a
  descriptor.
- For robust transaction lookups beyond wallet-only data, running `bitcoind`
  with `txindex=1` is recommended.

## Development

The `fuzzing` feature exports two parsers to a fuzz crate:
`convert_raw_transaction_json` (a `getrawtransaction` reply, as a scan converts it) and
`hardened_as_h` (the descriptor rewrite sent to `getdescriptorinfo`). It is off by
default, unstable and outside semver: what it exports may change or go in any release,
and it is not part of the documented API.

```bash
cargo test -p stealth-bitcoincore --features fuzzing
cargo test -p stealth-bitcoincore
```

## Changes

Every release is listed in the [changelog](https://github.com/stealth-bitcoin/stealth/blob/main/CHANGELOG.md).

## License

[MIT](https://github.com/stealth-bitcoin/stealth/blob/main/LICENSE)
