# Stealth API

`stealth-api` is the Rust HTTP transport layer for Stealth. It connects to a
running `bitcoind` via JSON-RPC, imports descriptors into temporary wallets,
builds a transaction graph, and runs privacy detectors from
`stealth-engine`.

## Running

```bash
# Stop any old API process, then start the current source build
pkill -f 'target/debug/stealth-api' 2>/dev/null || true

# Auto-detects local bitcoind RPC port (prefers 18443, then 8332/18332/38332)
# and uses credentials from bitcoin.conf or local cookie files.
cargo run --bin stealth-api
```

Set auth explicitly with username/password:

```bash
STEALTH_RPC_URL=http://127.0.0.1:8332 \
STEALTH_RPC_USER=user \
STEALTH_RPC_PASS=pass \
  cargo run --bin stealth-api
```

Or use a cookie file:

```bash
STEALTH_RPC_URL=http://127.0.0.1:8332 \
STEALTH_RPC_COOKIE=~/.bitcoin/.cookie \
  cargo run --bin stealth-api
```

Configure the listen address with `STEALTH_API_BIND` (default `127.0.0.1:20899`).

Browsers may only call the API from loopback origins (`http://localhost`,
`http://127.0.0.1` and `http://[::1]`, on any port). The frontend is not
affected: it calls `/api` through the Vite proxy, which the browser treats as
the page's own origin, so CORS does not apply. To allow another web origin, pass it with
`--allow-origin` (repeatable) or list it in `STEALTH_API_ALLOW_ORIGINS`
(comma-separated). Each value is an exact origin, `scheme://host[:port]` with no
path; the API refuses to start on a malformed one. Hosts must be ASCII (use the
punycode form of an internationalised name), IPv4 addresses must be four
decimal numbers without leading zeros, and a default port such as `:443` is
dropped to match what browsers send. `stealth-api --help` lists the flags and
the environment variables; any other unknown argument stops startup.
Added origins also get `Access-Control-Allow-Private-Network`, which some
Chrome versions ask for before a public page may reach a loopback address.

```bash
cargo run --bin stealth-api -- --allow-origin https://wallet.example.org
```

### Host check

CORS only decides which web pages may read the API's responses. It does not
stop DNS rebinding, where an attacker's domain resolves to `127.0.0.1` and the
page becomes same-origin with the API. So every request, preflights included,
must name the API in its `Host` header; any other request gets
`403 Host not allowed` before it reaches a route. Accepted are:

- `localhost`, `127.0.0.1` and `[::1]` on the bound port (for example
  `localhost:20899`), and the port may be left out when it is 80;
- the bound address itself, such as `192.168.1.20:20899`, unless it is
  `0.0.0.0` or `[::]` (an IPv4-mapped bind such as `[::ffff:192.168.1.20]` is
  accepted in its IPv4 form, and `[::ffff:0.0.0.0]` counts as `0.0.0.0`);
- each host added with `--allow-host` (repeatable) or `STEALTH_API_ALLOW_HOSTS`
  (comma-separated).

A request without a `Host` header, with a malformed one such as two ports or a
port with leading zeros, or with a loopback name on another port, is refused. A request with more than one
`Host` header gets `400 More than one Host header`, as RFC 9112 asks. When the
request line carries a full URL (`GET http://localhost:20899/... HTTP/1.1`),
its host is checked instead of the `Host` header, since the RFC says it takes
precedence; an `https://` URL without a port means port 443.

Added hosts are written `host` or `host:port`, one per `--allow-host`, where
the host is a name of letters, digits, `-` and `.`, an IPv4 address or a
bracketed IPv6 address, and the port has no leading zeros; anything else
stops startup. They are matched exactly,
ignoring case, except that `:80` and no port count as the same, since clients
leave port 80 out. An explicit `:443` is refused at startup unless the API
itself listens on 443, since a client behind an HTTPS proxy leaves that port
out too: write `stealth.lan`, not `stealth.lan:443`. A host written without a
port also matches an `https://` URL without a port; one written with `:80`
does not. Write hosts the way clients send them: `stealth.lan:20899` when
clients connect to that port directly, or `stealth.lan` alone behind a reverse
proxy on port 80 or 443 that passes the original `Host` through. When the API
itself is not on port 80, a host written without a port gets a startup
warning, since clients reaching the API directly send the port too, unless the
bound port already accepts that name, as it does for `localhost`.

Binding to `0.0.0.0` or `[::]` does not open the API to other names: only the
loopback names and the added hosts pass, and the API logs a warning when none
are added. Bound to one address, that address passes too, so no warning is
logged. For a scoped link-local bind such as `[fe80::1%2]:20899`, the bound
address is accepted without its zone (`[fe80::1]:20899`), and a `Host` that
carries a zone (`[fe80::1%252]:20899`) is refused; the API logs a warning
saying so. To reach an API bound to every interface from another machine, add
the name or address that machine uses:

```bash
STEALTH_API_BIND=0.0.0.0:20899 cargo run --bin stealth-api -- --allow-host 192.168.1.20:20899
```

The frontend needs nothing: the Vite proxy rewrites `Host` to its target,
`localhost:20899`. A proxy that keeps the browser's `Host`, such as
`localhost:5173`, needs that value added.

If you see `Connection refused (os error 111)`, either:
1. an old `stealth-api` process is still running, or
2. `bitcoind` RPC is not reachable on the detected/configured URL.

## API

### `POST /api/wallet/scan`

Accepts one mutually-exclusive source:

| Field | Type | Description |
|-------|------|-------------|
| `descriptor` | `string` | Single output descriptor; a multipath one (`/<0;1>/*`) is scanned as all of its paths |
| `descriptors` | `string[]` | Multiple descriptors |
| `utxos` | `UtxoInput[]` | Raw UTXO set |
| `cache_wallet` | `bool` | Optional, default `false`. Keep a watch-only wallet named after the descriptors on the node so repeat scans only pay Core's incremental catch-up. The viewing key stays in the node's wallet directory until removed by hand. |
| `max_txs` | `number` | Optional, default `5000`. The most transactions the scan loads: of this scan's history, or for a `utxos` body of the history of the pasted outputs' addresses; see below. |
| `no_limits` | `bool` | Optional, default `false`. Lifts `max_txs`, and `max_own_transfers` unless that is given. Cannot be combined with `max_txs`. |
| `max_own_transfers` | `number` | Optional, default `1000`. The most transactions a descriptor scan looks up while it follows transfers between the wallet's own addresses; see below. `0` turns that walk off. `no_limits` lifts it unless it is given. |

**Descriptor scan flow:** creates a blank watch-only wallet, imports the
descriptor(s) with a full blockchain rescan, builds a `TxGraph`, runs all
18 detectors, then unloads the temporary wallet. With `cache_wallet` the
wallet is kept instead; a cached wallet whose build failed or was cancelled
is built again on the next scan rather than trusted.

**UTXO scan flow:** resolves each UTXO's address from the node, fetches the
chain history of those addresses the way a descriptor scan does (one `addr()`
import and rescan for all of them), builds the transaction graph from the
pasted outputs plus that history, and runs the detectors. When the node cannot
serve the history, the scan completes on the pasted outputs alone and
`stats.addresses_without_history` says how many addresses that affected.

**Transactions left out:** a scan leaves some wallet transactions out of the
analysis and lists them in `stats`, as hex txids:
`conflicted_txids` for those Core reports at negative confirmations (it, or a
transaction it depends on, conflicts with another one; they can only come
back if a reorg removes the conflicting block), `mempool_conflicted_txids`
for unconfirmed ones a transaction in the mempool conflicts with, such as the
original of a fee bump or a payment double-spent by a raw transaction (each an
object with `txid` and `conflicts_with`; the conflicting transaction is
analyzed only when the wallet lists it and the scan keeps it),
`abandoned_txids` for those abandoned in the scan's own wallet,
`orphaned_txids` for coinbases from a block no longer in the chain (they can
only come back if a reorg restores that block; Core also marks them abandoned,
but they are listed here instead), and `unavailable_txids` for unconfirmed ones the node does not have (replaced or
double-spent, expired or evicted from the mempool, never broadcast, or
depending on a transaction that was; such a one may still confirm, unless it or a
transaction it depends on has a conflicting transaction mined). The abandoned list fills
when someone abandons a transaction in Stealth's cache wallet, or when Core
abandons the spend of a coinbase a reorg removed; one abandoned in the user's
own wallet lands in `unavailable_txids`. A wallet transaction the
node cannot serve still fails the scan when it is confirmed, or when the node
answers with any error other than not found. `mempoolconflicts`,
which `mempool_conflicted_txids` relies on, appeared in Bitcoin Core 28.0; on
an older node an unmined fee bump's original lands in `unavailable_txids`. A
scan that hits an unconfirmed transaction the node does not have while the
node is still loading its mempool fails, asking to scan again later; otherwise
those transactions are fetched once more and only what is still missing is
listed. This adds a `getmempoolinfo` call, made only when an unconfirmed
transaction is missing; a node that refuses it is treated as having loaded. A fresh scan wallet
only sees the active chain and the mempool, so through this API the lists can
be non-empty only for a scan with `cache_wallet`, whose wallet was watching
when these transactions were in the mempool.

**History limit:** after the rescan, the scan reads the scan wallet's
transaction count (`getwalletinfo`) before it loads any of the history, since
loading a large one makes `bitcoind` grow its memory and keep it. Above
`max_txs` the scan stops, unloads the scan wallet (a cache wallet stays on
disk, complete, for the next scan) and fails with the count and the limit. A
UTXO scan counts the history of the pasted outputs' addresses, which it loads
in one wallet, the same way, and its message names "the history of the
pasted outputs' addresses" instead of "this scan's history". An RPC user the
node refuses `getwalletinfo` (`rpcwhitelist`) gets no count, so its scans go
on unchecked and the gateway warns once on stderr; allow `getwalletinfo` to
have the limit checked. With `cache_wallet`, a repeat scan loads the existing
cache wallet into `bitcoind` before the count, so its history is already in
the node's memory when the limit is checked. To go on, send the same scan again with
`no_limits: true`, or with `max_txs` set to at least the count, higher if the
history may grow before the scan reaches it. Without `cache_wallet` the whole
rescan runs again, so on a heavy history the scan pays the rescan time twice;
with it, the cache wallet left on disk is loaded with only the catch-up
rescan. The CLI avoids the second rescan by asking in the middle of the scan.

`POST /api/wallet/scan` answers `422`. A body whose field has the wrong type
also answers `422`, with the code `invalid_input`, so tell the two apart by
`error.code == "history_too_large"`, not by the status alone:

```json
{
  "error": {
    "code": "history_too_large",
    "message": "this scan's history holds 12345 transactions, more than the limit of 5000; loading it can take long and put a heavy load on the node",
    "of": "wallet",
    "tx_count": 12345,
    "limit": 5000
  }
}
```

A job from `POST /api/wallet/scans` (same body) ends as `failed`, with
`limit_exceeded` set (it is `null` on every other status). In both, `of` is
`wallet` for a descriptor scan and `pasted_addresses` for a UTXO scan. A
failed job's `error` is the same object the synchronous route answers with
(see [Errors](#errors)):

```json
{
  "state": "failed",
  "progress": null,
  "report": null,
  "error": {
    "code": "history_too_large",
    "message": "this scan's history holds 12345 transactions, more than the limit of 5000; loading it can take long and put a heavy load on the node",
    "of": "wallet",
    "tx_count": 12345,
    "limit": 5000
  },
  "limit_exceeded": { "of": "wallet", "tx_count": 12345, "limit": 5000 }
}
```

**Own transfers:** Core's `listtransactions` leaves out a transaction that
pays only the wallet's change addresses, so a chain of such transfers is
reached only as ancestors, and the ancestor depth stops there. Past that depth
a descriptor scan keeps walking back through the transactions that pay one of
its addresses, one `getrawtransaction` lookup each, at most
`max_own_transfers` of them (failed lookups count too). Where the cap stops
the walk, the gateway warns on stderr and the history may lack the spends
made before it; with `max_own_transfers: 0` it says the walk is off.
`no_limits` lifts the cap unless `max_own_transfers` is given too. The default
matches the 1,000 change addresses a scan derives, so it covers a run of
transfers that each pay a fresh change address; on one local regtest node
1,000 lookups added about 0.2 s to a scan, while a remote node adds one round
trip per transfer.

**Coins spent from an address:** a scan of a ranged descriptor reads the scan
wallet's `listdescriptors` to tell whether the wallet used addresses past the
range the scan derives; if it did, every count of coins spent is a floor
(`signed_inputs_at_least`). Core notices use past the range only up to its
keypool lookahead (1000 by default) beyond the highest index it saw paid, so a
jump larger than that is not seen. If the node refuses `listdescriptors` to
the RPC user, a scan without `cache_wallet`, or the first scan with one, gives
the counts as floors and the gateway warns once on stderr. A scan that reuses
a cache wallet needs `listdescriptors` allowed.

#### Example (real descriptor from Bitcoin Core)

```bash
RPC="bitcoin-cli -regtest -rpcport=18443 -rpcuser=localuser -rpcpassword=localpass"
WALLET="scanwallet_$(date +%s)"

$RPC createwallet "$WALLET" >/dev/null
ADDR="$($RPC -rpcwallet="$WALLET" getnewaddress)"
DESC="$($RPC -rpcwallet="$WALLET" getaddressinfo "$ADDR" | jq -r '.desc')"

curl 'http://localhost:20899/api/wallet/scan' \
  -H 'content-type: application/json' \
  -d "{\"descriptor\":\"$DESC\"}" | jq
```

#### Responses

`200` is a finished scan, its body a `Report`; any other status carries the
error object described in [Errors](#errors).

### Errors

Every error the API answers itself, on every route, has this body:

```json
{
  "error": {
    "code": "node_rpc_error",
    "message": "listunspent: Requested wallet does not exist or is not loaded (RPC error -18)",
    "rpc_method": "listunspent",
    "rpc_code": -18
  }
}
```

What a client can rely on:

- `error.code` is always present and is one of the names in the table below.
  The names are stable: branch on them, not on the status or the message. For
  a scan's failure the code is the name of its kind in `stealth-model`
  (`ErrorKind::name`), so a program using the crates reads the same words.
- `error.message` is always present: a sentence for a person, naming the
  failing call and input where there is one. Its wording may change; never
  parse it. It never carries the node's credentials.
- `error.input` names the input an `invalid_input` is about, when the scan
  knows it: `kind` is `descriptor`, `own_descriptor` or `pasted_addresses`, and
  `index` its position from 1 in the request where it has one. The message
  never quotes the input, which may hold a key.
- `error.rpc_method` is the RPC method the node answered with an error, for
  `node_rpc_error`.
- `error.rpc_code` is Bitcoin Core's own JSON-RPC error code (`-5` invalid
  address or key, `-28` still starting up, and so on), present for
  `node_rpc_error` and for a `node_busy` that came with one, absent otherwise.
- `error.reason` says why for `history_unavailable`: `no_wallet_support`,
  `pruned`, `assumeutxo` or `no_txindex`.
- `error.txid` is the transaction for `not_found` and `node_tx_missing`, and
  `error.vout` the pasted output's index for a `not_found` looked up for one.
- `error.of`, `error.tx_count` and `error.limit` are present only for
  `history_too_large`.

A failed scan job carries the same object in its `error` field. So does a
request whose body the route cannot read: `invalid_input` with the status `400`
(not JSON), `413` (over 2 MiB), `415` (not `Content-Type: application/json`)
or `422` (JSON of another shape), named by line and column, never by its
content. Only a path no route serves (`404`) or a method the route does not
take (`405`) answers with an empty body, and the Host check with its plain-text
`403`/`400`.

| Status | `error.code` | Meaning | What to do |
|--------|--------------|---------|------------|
| `400` | `invalid_input` | The request or its input cannot be used (a body the route cannot read answers `413`, `415` or `422` with this code, as above): no or several input sources, an empty list, a descriptor or address the node cannot parse, a private key, limits that cannot go together | Fix the input |
| `404` | `not_found` | The node, with a synced `txindex`, does not know a pasted output's transaction, or the scan job id is unknown; `txid` and `vout` name the output. Without a `txindex` the node cannot tell an unknown txid from a confirmed one, and answers `history_unavailable` | Check the txid and output |
| `409` | `cancelled` | The scan's rescan was aborted on the node (`abortrescan`) before it finished | Scan again; a job cancelled through `DELETE` reports `state: "cancelled"` instead |
| `422` | `history_too_large` | The history is above `max_txs` (see above) | Send again with `no_limits` or a higher `max_txs` |
| `500` | `internal_error` | A failure on this machine that is neither the input's nor the node's; the message never carries a panic's text | Report it |
| `500` | `engine_misconfigured` | The detector thresholds the API was built or started with cannot go together | Fix the server's settings |
| `502` | `node_rpc_error` | Bitcoin Core answered the call with an error, such as a database or disk error creating the scan wallet (`-4`); `rpc_code` keeps its code | Read the message; it is the node's |
| `502` | `node_auth_failed` | The node refused the API's credentials (401) | Check `STEALTH_RPC_USER`/`STEALTH_RPC_PASS` or the cookie, then restart the API |
| `502` | `node_forbidden` | The node refused a call with a 403: `rpcwhitelist` leaves it out, or `rpcallowip` this host | Allow the call or the host on the node |
| `502` | `node_tx_missing` | The node, with a synced `txindex`, lists a confirmed transaction in the scanned history (a wallet's, or a pasted output address's) and then cannot return it; its wallet and its indexes disagree | Check the node: let a running rescan finish, or reindex; report it if it persists |
| `502` | `node_bad_reply` | The node's reply could not be read (not JSON, a field missing or out of range) | Check that the URL is a Bitcoin Core RPC port and not a proxy |
| `502` | `history_unavailable` | The node cannot serve the history; `reason` says why: wallet support disabled or built without descriptor wallets (`no_wallet_support`), blocks pruned, or a confirmed transaction to look up on a pruned node, which cannot run `-txindex` (`pruned`), blocks not yet synced (`assumeutxo`), or no synced `txindex` to look up a confirmed transaction of the history or a pasted output (`no_txindex`) | Use a node with descriptor wallet support and the blocks kept; for `no_txindex`, start it with `-txindex` |
| `503` | `node_unreachable` | The node did not answer: connection refused, reset, unknown host | Start the node, or check `STEALTH_RPC_URL` |
| `503` | `node_cookie_unreadable` | The RPC cookie file cannot be used: none found, unreadable, or not `user:password`. The body never names the file; the API logs it | Check the cookie file the API was given and its permissions, then restart the API |
| `503` | `node_busy` | The node is starting up (`rpc_code` `-28`), its work queue is full, it is still loading its mempool, or the scan wallet is still rescanning (`rpc_code` `-4`) | Wait and try again |
| `503` | `scanner_not_configured` | The API has no usable node settings: no credentials at all (no user and password, and no cookie file or datadir to find one in), or, in an app built with the library, no node. Settings the `stealth-api` binary cannot use at all (an RPC URL that is not `http://host:port`, a config file it cannot read) stop it at startup instead | Set `STEALTH_RPC_URL` and the credentials, then restart the API |

## Environment variables

| Variable | Description |
|----------|-------------|
| `STEALTH_API_BIND` | Listen address (default `127.0.0.1:20899`) |
| `STEALTH_API_ALLOW_ORIGINS` | Extra web origins allowed by CORS, comma-separated (loopback origins are always allowed; same as repeating `--allow-origin`) |
| `STEALTH_API_ALLOW_HOSTS` | Extra `Host` header values the API answers to, comma-separated (loopback names on the bound port are always accepted; same as repeating `--allow-host`) |
| `STEALTH_RPC_URL` | bitcoind RPC endpoint (overrides auto-detection) |
| `STEALTH_RPC_USER` | RPC username (otherwise read from `bitcoin.conf` when available) |
| `STEALTH_RPC_PASS` | RPC password (otherwise read from `bitcoin.conf` when available) |
| `STEALTH_RPC_COOKIE` | Path to `.cookie` file (otherwise API auto-detects common local cookie locations) |

## E2E test (regtest)

The API includes an end-to-end regtest integration test that:
1. creates wallets,
2. gets a real descriptor from `bitcoind`,
3. scans once with no history (`summary.analyzed_nothing = true`, `summary.clean = false`),
4. creates/mine transactions,
5. scans again and asserts findings (`summary.clean = false`).

Run it with:

```bash
cargo test -p stealth-api scan_descriptor_clean_then_findings_after_regtest_activity -- --nocapture
```

## Changes

Every release is listed in the [changelog](https://github.com/stealth-bitcoin/stealth/blob/main/CHANGELOG.md).
