#!/usr/bin/env bash
# =============================================================================
# setup.sh — Bootstrap Bitcoin Core regtest for stealth-cli development
# =============================================================================
# Creates a local regtest environment with a funded wallet, then prints the
# descriptor and a ready-to-use stealth-cli command.
#
# Prerequisites: bitcoind, bitcoin-cli, cargo (Rust toolchain).
#
# Usage:
#   ./scripts/setup.sh           # keep existing chain state
#   ./scripts/setup.sh --fresh   # wipe regtest, start from genesis
# =============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF="$REPO_DIR/bitcoin.conf"
DATADIR="$REPO_DIR/.bitcoin-regtest"
WALLET="scanwallet_cli"
INITIAL_BLOCKS=101
ADDR=""

# ─── Parse args ───────────────────────────────────────────────────────────────
FRESH=0
for arg in "$@"; do
  [[ "$arg" == "--fresh" ]] && FRESH=1
done

# ─── Ensure bitcoin.conf exists ──────────────────────────────────────────────
if [[ ! -f "$CONF" ]]; then
  if [[ -f "$REPO_DIR/bitcoin.conf.example" ]]; then
    cp "$REPO_DIR/bitcoin.conf.example" "$CONF"
    echo "Copied bitcoin.conf.example → bitcoin.conf"
  else
    echo "error: bitcoin.conf not found (copy bitcoin.conf.example first)" >&2
    exit 1
  fi
fi

# ─── Helpers ──────────────────────────────────────────────────────────────────
bcli() { bitcoin-cli -datadir="$DATADIR" -conf="$CONF" -regtest -rpcport=18443 "$@"; }

# ─── Optionally wipe regtest chain ───────────────────────────────────────────
if [[ $FRESH -eq 1 ]]; then
  bcli stop 2>/dev/null || true
  sleep 2
  rm -rf "$DATADIR"
  echo "Wiped regtest data"
fi

# ─── Start bitcoind if not running ───────────────────────────────────────────
mkdir -p "$DATADIR"
if ! bcli getblockchaininfo >/dev/null 2>&1; then
  bitcoind -datadir="$DATADIR" -conf="$CONF" -daemon
  echo -n "Waiting for bitcoind"
  for _ in $(seq 1 60); do
    if bcli getblockchaininfo >/dev/null 2>&1; then
      echo " ready"
      break
    fi
    echo -n "."
    sleep 0.5
  done
fi

# ─── Create / load wallet ────────────────────────────────────────────────────
if ! bcli -rpcwallet="$WALLET" getwalletinfo >/dev/null 2>&1; then
  bcli loadwallet "$WALLET" >/dev/null 2>&1 || bcli createwallet "$WALLET" >/dev/null
fi

# ─── Mine initial blocks ─────────────────────────────────────────────────────
BLOCKS=$(bcli getblockcount)
if [[ $BLOCKS -lt $INITIAL_BLOCKS ]]; then
  NEED=$(( INITIAL_BLOCKS - BLOCKS ))
  ADDR=$(bcli -rpcwallet="$WALLET" getnewaddress "" bech32)
  bcli generatetoaddress "$NEED" "$ADDR" >/dev/null
  echo "Mined $NEED blocks (now at $(bcli getblockcount))"
fi

# ─── Print descriptor for stealth-cli ─────────────────────────────────────────
# Core names the descriptor an address comes from in getaddressinfo's
# parent_desc. A new bech32 address comes from the active external wpkh
# descriptor, the one that holds the coins mined above. bitcoin-cli
# pretty-prints `"key": "value"`, so any spacing around the colon is allowed.
[[ -n "$ADDR" ]] || ADDR=$(bcli -rpcwallet="$WALLET" getnewaddress "" bech32)
INFO=$(bcli -rpcwallet="$WALLET" getaddressinfo "$ADDR")
DESC=$(printf '%s\n' "$INFO" \
  | grep -oE '"parent_desc"[[:space:]]*:[[:space:]]*"[^"]*"' \
  | sed -E 's/^"parent_desc"[[:space:]]*:[[:space:]]*"//;s/"$//') || true
if [[ "$DESC" != wpkh\(*/0/\*\)* ]]; then
  echo "error: no active external wpkh descriptor in wallet $WALLET" >&2
  exit 1
fi

# The CLI reads no bitcoin.conf. With an rpcpassword for regtest, Core writes
# no cookie, so the CLI needs the same user and password; otherwise it reads
# the cookie. A value applies to regtest at the top of the file, under
# [regtest] or as regtest.<key>, the section first; '#' starts a comment.
conf_value() {
  awk -v key="$1" '
    { sub(/#.*/, ""); gsub(/^[ \t]+|[ \t\r]+$/, "") }
    /^\[.*\]$/ { section = substr($0, 2, length($0) - 2); next }
    {
      eq = index($0, "=")
      if (eq == 0) next
      k = substr($0, 1, eq - 1); v = substr($0, eq + 1)
      gsub(/[ \t]+$/, "", k); gsub(/^[ \t]+/, "", v)
      net = section
      if (section == "" && k == "regtest." key) { net = "regtest"; k = key }
      if (k != key) next
      if (net == "regtest" && !in_net) { net_v = v; in_net = 1 }
      if (net == "" && !in_top) { top_v = v; in_top = 1 }
    }
    END { if (in_net) print net_v; else if (in_top) print top_v }
  ' "$CONF"
}
RPC_USER=$(conf_value rpcuser)
RPC_PASS=$(conf_value rpcpassword)

echo ""
echo "Regtest ready."
echo ""
# Single-quoted for the shell, so a descriptor with ' hardened markers pastes.
shell_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

echo "Descriptor:"
echo "  $DESC"
echo ""
# Core writes no cookie whenever rpcpassword is set, so the password decides.
if [[ -n "$RPC_PASS" ]]; then
  echo "Run (type the rpcpassword from bitcoin.conf at the prompt; it is not shown):"
  if [[ -n "$RPC_USER" ]]; then
    CLI_AUTH="--rpc-user $(shell_quote "$RPC_USER")"
  else
    echo "  # bitcoin.conf has no rpcuser for regtest. To give the CLI one,"
    echo "  # add rpcuser=<name> next to rpcpassword, restart the node, put it below."
    CLI_AUTH="--rpc-user '<rpcuser>'"
  fi
  echo "  printf 'rpcpassword: '; IFS= read -rs STEALTH_RPC_PASS; echo; export STEALTH_RPC_PASS"
else
  echo "Run:"
  CLI_AUTH="--rpc-cookie $(shell_quote "$DATADIR/regtest/.cookie")"
fi
echo "  cargo run --bin stealth-cli -- scan \\"
echo "    --descriptor $(shell_quote "$DESC") \\"
echo "    --rpc-url http://127.0.0.1:18443 \\"
echo "    $CLI_AUTH \\"
echo "    --format text"
