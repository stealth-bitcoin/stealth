import { describe, it, expect } from 'vitest'
import { scanErrorMessage } from './scanErrorMessage'

const say = (code, message = 'details here') => scanErrorMessage({ code, message })

describe('scanErrorMessage', () => {
  it('asks to fix the input when the input is invalid', () => {
    expect(say('invalid_input')).toMatch(/check the descriptor, address or outputs/i)
  })

  it('asks to check the txid and output when the node does not know the transaction', () => {
    expect(say('not_found')).toMatch(/does not know this transaction/i)
    expect(say('not_found')).toMatch(/check the transaction id/i)
  })

  it('points at the node, not the txid, when the node lists a transaction it cannot return', () => {
    const text = say('node_tx_missing')
    expect(text).toMatch(/lists a transaction it cannot return/i)
    expect(text).toMatch(/reindex/i)
    expect(text).not.toMatch(/check the transaction id/i)
  })

  it('says a pasted output a node without txindex cannot look up needs -txindex, not a txid fix', () => {
    const text = scanErrorMessage({ code: 'history_unavailable', reason: 'no_txindex', message: 'pasted output' })
    expect(text).toMatch(/-txindex/)
    expect(say('not_found')).not.toMatch(/-txindex/)
  })

  it('asks to fix the server when the engine settings cannot be used', () => {
    expect(say('engine_misconfigured')).toMatch(/server/i)
  })

  it('says the RPC URL does not look like Bitcoin Core when the reply cannot be read', () => {
    expect(say('node_bad_reply')).toMatch(/bitcoin core rpc port/i)
  })


  it('asks for -txindex, not a reindex, when the node has no txindex to serve the history', () => {
    const text = scanErrorMessage({ code: 'history_unavailable', reason: 'no_txindex', message: 'm' })
    expect(text).toMatch(/-txindex/)
    expect(text).not.toMatch(/reindex/i)
    expect(text).not.toMatch(/pruned/i)
  })

  it('says why else the node cannot serve the history', () => {
    expect(scanErrorMessage({ code: 'history_unavailable', reason: 'pruned' })).toMatch(/pruned/i)
    // A pruned node cannot run -txindex, so it is never asked to.
    const pruned = scanErrorMessage({ code: 'history_unavailable', reason: 'pruned' })
    expect(pruned).toMatch(/cannot run -txindex/i)
    expect(pruned).not.toMatch(/restart it with -txindex/i)
    // A node set to prune may have pruned nothing yet: say what holds for it either way.
    expect(pruned).not.toMatch(/dropped blocks this history needs/i)
    expect(pruned).toMatch(/may be gone/i)
    expect(scanErrorMessage({ code: 'history_unavailable', reason: 'no_wallet_support' })).toMatch(
      /descriptor wallet/i,
    )
  })

  it('asks to check the cookie file when the API cannot read it', () => {
    expect(say('node_cookie_unreadable')).toMatch(/cookie file/i)
    expect(say('node_cookie_unreadable')).toMatch(/restart the api/i)
  })

  it('says a rescan aborted on the node cancelled the scan', () => {
    expect(say('cancelled')).toMatch(/aborted on your bitcoin node/i)
  })

  it('asks to start the node when it cannot be reached', () => {
    expect(say('node_unreachable')).toMatch(/start the node/i)
  })

  it('asks to check the credentials when the node refuses them', () => {
    expect(say('node_auth_failed')).toMatch(/check the rpc user and password, or the cookie file/i)
  })

  it('asks to allow the call for the RPC user or the host when the node forbids it', () => {
    expect(say('node_forbidden')).toMatch(/rpcwhitelist/i)
    expect(say('node_forbidden')).toMatch(/rpcallowip/i)
  })

  it('asks to wait when the node is busy', () => {
    expect(say('node_busy')).toMatch(/wait a moment and try again/i)
  })

  it('asks to configure the API when it has no node or no credentials', () => {
    expect(say('scanner_not_configured')).toMatch(/STEALTH_RPC_URL/)
    expect(say('scanner_not_configured')).toMatch(/credentials/i)
    // The API answers no other scanner code.
    expect(say('scanner_misconfigured')).toMatch(/^Scan failed\./)
  })

  it('says what to do about a node error, a reply it cannot read and a history it cannot serve', () => {
    expect(say('node_rpc_error')).toMatch(/read the details below; they are the node's/i)
    expect(say('node_bad_reply')).toMatch(/bitcoin core rpc port and not a proxy/i)
    expect(say('history_unavailable')).toMatch(/descriptor wallet support and the blocks kept/i)
  })

  it('says what to do about an internal error, a cancelled scan and a history above the limit', () => {
    expect(say('internal_error')).toMatch(/report it/i)
    expect(say('cancelled')).toMatch(/scan again/i)
    expect(say('history_too_large')).toMatch(/raise the limit or scan without one/i)
  })

  it('reads an error sent as a plain string as its details', () => {
    expect(scanErrorMessage('the node is down')).toBe('Scan failed. Details: the node is down')
  })

  it('keeps the node message as the details', () => {
    expect(say('node_rpc_error', 'listunspent: boom (RPC error -1)')).toContain(
      'Details: listunspent: boom (RPC error -1)',
    )
  })

  it('falls back to the message for a code it does not know', () => {
    expect(say('something_new', 'it broke')).toBe('Scan failed. Details: it broke')
  })

  it('falls back to a generic message without an error', () => {
    expect(scanErrorMessage(null)).toBe('Scan failed. Please try again.')
    expect(scanErrorMessage({ code: 'something_new' })).toBe('Scan failed. Please try again.')
  })
})
