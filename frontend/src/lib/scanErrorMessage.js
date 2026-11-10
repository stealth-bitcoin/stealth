// What the user can do about each error code the API answers with (api/README.md lists them).
const ADVICE = {
  invalid_input: 'Stealth cannot use this input. Check the descriptor, address or outputs and try again.',
  not_found: 'Your Bitcoin node does not know this transaction. Check the transaction id and output number.',
  node_tx_missing:
    'Your Bitcoin node lists a transaction it cannot return, so its wallet and its indexes disagree. Let a running rescan finish, or reindex the node, then try again.',
  node_cookie_unreadable:
    "Stealth could not read your Bitcoin node's cookie file. Check the cookie file the API was given and its permissions, then restart the API.",
  node_unreachable: 'Stealth could not reach your Bitcoin node. Start the node, or check the RPC URL the API was given, then try again.',
  node_auth_failed: "Your Bitcoin node refused Stealth's credentials. Check the RPC user and password, or the cookie file, then restart the API.",
  node_forbidden:
    "Your Bitcoin node does not allow a call this scan needs. Allow it for this RPC user (rpcwhitelist) or the API's host (rpcallowip), then try again.",
  node_busy: 'Your Bitcoin node is busy or still starting up. Wait a moment and try again.',
  node_rpc_error: "Your Bitcoin node answered with an error. Read the details below; they are the node's.",
  node_bad_reply:
    "Your Bitcoin node sent a reply Stealth could not read. Check that the API's RPC URL is a Bitcoin Core RPC port and not a proxy.",
  history_unavailable:
    'Your Bitcoin node cannot serve this history (a pruned node, or one with wallet support disabled or built without descriptor wallets). Use a node with descriptor wallet support and the blocks kept.',
  history_too_large: 'This history is above the scan limit. Raise the limit or scan without one, then try again.',
  cancelled: 'The scan was cancelled: its rescan was aborted on your Bitcoin node. Scan again.',
  engine_misconfigured:
    "The scanner's own detector settings cannot be used. Fix the server's settings and restart the API.",
  internal_error: 'Stealth failed on this machine, not because of your input or your node. Try again, and report it if it persists.',
  scanner_not_configured:
    'The API has no Bitcoin node to use, or no credentials for it. Set STEALTH_RPC_URL and the RPC user and password, or the cookie file, then restart the API.',
}

// Why the node cannot serve a history, when the API says (`reason`).
const HISTORY_UNAVAILABLE = {
  no_txindex:
    'Your Bitcoin node needs -txindex to look up a confirmed transaction of this scan. Restart it with -txindex and let the index sync, then try again.',
  pruned:
    'Your Bitcoin node runs pruned: it cannot run -txindex to look up a confirmed transaction, and blocks this history needs may be gone. Use a node that keeps its blocks.',
  assumeutxo:
    'Your Bitcoin node has not validated the blocks this history needs yet (assumeutxo). Let its background sync finish, then try again.',
  no_wallet_support:
    'Your Bitcoin node runs without wallet support or descriptor wallets, which the scan needs. Use a node with descriptor wallet support.',
}

/** The text shown for an API `error` object ({ code, message, reason }), or a plain string. */
export function scanErrorMessage(error) {
  const { code, message, reason } = typeof error === 'string' ? { message: error } : (error ?? {})
  const advice =
    (code === 'history_unavailable' && HISTORY_UNAVAILABLE[reason]) || ADVICE[code] || 'Scan failed.'
  if (message) return `${advice} Details: ${message}`
  return advice === 'Scan failed.' ? 'Scan failed. Please try again.' : advice
}
