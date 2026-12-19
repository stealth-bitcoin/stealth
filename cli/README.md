# stealth-cli

A command-line scanner for the privacy of a Bitcoin wallet. It reads the
wallet's history from a Bitcoin Core node over RPC, runs the detectors of
[`stealth-engine`](https://crates.io/crates/stealth-engine) and prints what
they found, as text or JSON.

## Install

```bash
cargo install stealth-cli
```

It needs a Bitcoin Core node it can reach over RPC. A descriptor scan imports
the descriptors into a watch-only wallet on that node, so use a node you trust.

## Usage

```bash
stealth-cli scan \
  --descriptor 'wpkh([fingerprint/84h/0h/0h]xpub.../0/*)' \
  --rpc-url http://127.0.0.1:8332 \
  --rpc-cookie ~/.bitcoin/.cookie \
  --format text
```

The input is one of `--descriptor` (a descriptor or a bare extended public
key), `--descriptors <file>` (a JSON array) or `--utxos <file>` (a JSON array
of outputs). `stealth-cli` with no arguments prints every option.

Exit codes: 0 when the scan found nothing, 1 when it found something, 2 on an
error.

## Changes

Every release is listed in the [changelog](https://github.com/stealth-bitcoin/stealth/blob/main/CHANGELOG.md).

## License

MIT, see [LICENSE](https://github.com/stealth-bitcoin/stealth/blob/main/LICENSE).
