const PRIVATE_KEY = /\b[xtyzuv]prv/
const UTXO_LINE = /^[0-9a-fA-F]{64}:\d+$/
// Unhardened steps (an index or a multipath group like <0;1>), then an
// optional final *: a bare public key cannot derive hardened children.
const XPUB = /^(xpub|ypub|zpub|tpub|upub|vpub)[1-9A-HJ-NP-Za-km-z]{20,}(\/(\d+|<\d+(;\d+)+>))*(\/\*)?$/
const HARDENED = 2 ** 31

// Core takes at most one multipath group per key, with distinct indices,
// and every index below 2^31.
function validDerivation(key) {
  const steps = key.split('/').slice(1).filter((step) => step !== '*')
  if (steps.filter((step) => step.startsWith('<')).length > 1) return false
  return steps.every((step) => {
    const indices = step.replace(/^<|>$/g, '').split(';').map(Number)
    return indices.every((n) => n < HARDENED) && new Set(indices).size === indices.length
  })
}

// A marker ends a step: h0 inside an index is malformed, not hardened.
const HARDENED_MARK = /([\d*])[h'](?=[/;>]|$)/g
// Complete indices, each followed by ;, then at most one index being typed.
const OPEN_GROUP = /^(\d+[h']?;)*(\d+[h']?)?$/

// A bare key whose path would be valid with its hardened markers (h or ')
// removed. Only the path after the key is read. A trailing slash, or a last
// group still open that can still become valid (/<0;1), is allowed so the
// hint stays up while a path is typed.
function hasOnlyHardenedFault(value) {
  const slash = value.indexOf('/')
  if (slash < 0) return false
  const key = value.slice(0, slash)
  let path = value.slice(slash)
  let openHardened = false

  const open = path.match(/\/<([^>]*)$/)
  if (open) {
    if (!OPEN_GROUP.test(open[1])) return false
    const indices = open[1].split(';')
    const numbers = indices.filter(Boolean).map((index) => Number(index.replace(/[h']$/, '')))
    if (numbers.some((n) => n >= HARDENED)) return false
    // The last index may still grow (1 to 10, 0 to 01), so it joins the
    // repeat check only once it cannot: a hardened marker, or one more digit
    // would reach 2^31.
    const last = indices[indices.length - 1]
    const canGrow = !/[h']$/.test(last) && Number(last) * 10 < HARDENED
    const finished = canGrow ? indices.slice(0, -1) : indices
    const complete = finished.map((index) => Number(index.replace(/[h']$/, '')))
    if (new Set(complete).size !== complete.length) return false
    openHardened = indices.some((index) => /[h']$/.test(index))
    path = path.slice(0, open.index)
    if (path.includes('<') || path.includes('*')) return false
  } else if (path.endsWith('/')) {
    path = path.slice(0, -1)
    // Nothing can follow a wildcard, hardened or not.
    if (path.includes('*')) return false
  }

  const unhardened = path.replace(HARDENED_MARK, '$1')
  if (unhardened === path && !openHardened) return false
  return XPUB.test(key + unhardened) && validDerivation(key + unhardened)
}

const BECH32 = /^(bc1|tb1|bcrt1)[02-9ac-hj-np-z]{6,87}$/i
const LEGACY = /^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/

export function classifyInput(text) {
  const value = (text ?? '').trim()
  if (!value) return { kind: 'unknown', value }
  if (PRIVATE_KEY.test(value)) return { kind: 'private', value }

  const lines = value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  if (lines.every((l) => UTXO_LINE.test(l))) {
    const utxos = lines.map((l) => {
      const [txid, vout] = l.split(':')
      return { txid: txid.toLowerCase(), vout: Number(vout) }
    })
    return { kind: 'utxos', value, utxos }
  }

  if (XPUB.test(value) && validDerivation(value)) return { kind: 'xpub', value }
  if (value.includes('(') && value.includes(')')) return { kind: 'descriptor', value }
  if (BECH32.test(value) || LEGACY.test(value)) return { kind: 'address', value }
  if (hasOnlyHardenedFault(value)) return { kind: 'unknown', value, hint: 'hardened' }
  return { kind: 'unknown', value }
}
