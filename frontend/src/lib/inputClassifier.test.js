import { describe, it, expect } from 'vitest'
import { classifyInput } from './inputClassifier'

const XPUB = 'xpub6CatWdiZynkCminahu8Gmr7FAVnQXBTSMaBxn6qmBNkdm9tDkFzWmjmDrLBCQSTa7BHgpEjCXzMTCyDsQLSmcGYJHBB7cTwpqLNRKGP47uw'
// Same shape with a digit followed by h and by H inside the key itself (no
// checksum is checked here), so key characters are never read as path markers.
const XPUB_DIGIT_H = XPUB.replace('u8Gmr7', 'u8hmr7').replace('B7cTw', 'B7HTw')
const TXID = 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16'

describe('classifyInput: utxos', () => {
  it('classifies a single txid:vout line', () => {
    expect(classifyInput(`${TXID}:0`)).toEqual({
      kind: 'utxos',
      value: `${TXID}:0`,
      utxos: [{ txid: TXID, vout: 0 }],
    })
  })

  it('classifies multiple lines with numeric vouts', () => {
    const text = `${TXID}:1\n${TXID}:12`
    expect(classifyInput(text).kind).toBe('utxos')
    expect(classifyInput(text).utxos).toEqual([
      { txid: TXID, vout: 1 },
      { txid: TXID, vout: 12 },
    ])
  })

  it('tolerates surrounding spaces, blank lines and CRLF', () => {
    const text = `  ${TXID}:0  \r\n\r\n  ${TXID}:3\n`
    const result = classifyInput(text)
    expect(result.kind).toBe('utxos')
    expect(result.utxos).toEqual([
      { txid: TXID, vout: 0 },
      { txid: TXID, vout: 3 },
    ])
  })

  it('accepts uppercase hex and normalizes txid to lowercase', () => {
    const result = classifyInput(`${TXID.toUpperCase()}:5`)
    expect(result.kind).toBe('utxos')
    expect(result.utxos).toEqual([{ txid: TXID, vout: 5 }])
  })

  it('rejects a 63-char txid', () => {
    expect(classifyInput(`${TXID.slice(1)}:0`).kind).toBe('unknown')
  })

  it('rejects when any line is not txid:vout', () => {
    expect(classifyInput(`${TXID}:0\nnot-a-utxo`).kind).toBe('unknown')
  })

  it('rejects non-hex txid', () => {
    expect(classifyInput(`${'z'.repeat(64)}:0`).kind).toBe('unknown')
  })
})

describe.each([
  ['plain key', XPUB],
  ['key with 8h and 7H', XPUB_DIGIT_H],
])('classifyInput: xpub (%s)', (_, XPUB) => {
  it('is a key with the intended characters', () => {
    expect(XPUB).toHaveLength(111)
  })

  it.each(['/', '/8', '/84', '/0/', '/<0;1'])('shows no hint while %s is typed after a clean key', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).hint).toBeUndefined()
  })

  it.each(['/<0h', '/<0h;', "/<0;1'", '/<0h;1h', '/84h/<0h;1'])(
    'shows the hint at once for a hardened index in the open group %s',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).hint).toBe('hardened')
    }
  )

  it.each(["/0h/<1;1h", "/0h/<1;1'", '/0h/<5;0h;0h'])('drops the hint once the last open index %s repeats and cannot grow', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).hint).toBeUndefined()
  })

  it.each(['/84h/<0;0', '/0h/<5;0;0', '/0h/<0;00'])('keeps the hint for %s: the last index can still grow (0 to 01)', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).hint).toBe('hardened')
  })

  it.each(['/0h0/*', '/84h/0h0/0/*', '/1h1/<0;1>/*', "/0'0/*", '/0h0/', '/0h0/<0;1'])(
    'shows no hint for %s: a marker inside an index is malformed, not hardened',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).hint).toBeUndefined()
    }
  )

  it.each(['/0h/<1;10>/*', '/0h/<2;20;3>/*', '/0h/<0;01>/*'])('keeps the hint at every character of %s, typed and deleted', (path) => {
    const shown = []
    for (let end = 3; end <= path.length; end++) shown.push(classifyInput(`${XPUB}${path.slice(0, end)}`).hint)
    expect(shown.every((hint) => hint === 'hardened')).toBe(true)
  })

  it.each(['/*h/', "/*'/", '/*/', '/*h/<0h;1h', "/*'/<0", '/0h/*/', '/0h/*h/<0'])(
    'shows no hint for %s: nothing can follow a wildcard',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).hint).toBeUndefined()
    }
  )

  it.each(['/84h/<1000000000;1000000000', '/84h/<9999999999', '/0h/<0;1>/<2;3', '/0h/<;', '/0h/<0;;', '/0h/*/<0', '/0h/<0;1>/<'])(
    'drops the hint once the open group in %s cannot become valid',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`)).toEqual({ kind: 'unknown', value: `${XPUB}${suffix}` })
    }
  )

  it.each(['xpub', 'ypub', 'zpub', 'tpub', 'upub', 'vpub'])(
    'classifies %s-prefixed keys',
    (prefix) => {
      const key = prefix + XPUB.slice(4)
      expect(classifyInput(key)).toEqual({ kind: 'xpub', value: key })
    }
  )

  it('trims surrounding whitespace and newlines', () => {
    expect(classifyInput(`  ${XPUB}\n`)).toEqual({ kind: 'xpub', value: XPUB })
  })

  it('accepts a derivation suffix like /0/*', () => {
    expect(classifyInput(`${XPUB}/0/*`).kind).toBe('xpub')
  })

  it.each(['xpub', 'tpub'])('accepts a %s with a multipath suffix /<0;1>/*', (prefix) => {
    const key = `${prefix}${XPUB.slice(4)}/<0;1>/*`
    expect(classifyInput(key)).toEqual({ kind: 'xpub', value: key })
  })

  it.each(["/<0h;1h;2'>/*", '/<0;1h>/*', '/0h/*', "/0'/<0;1>/*", '/<0;1>/5h'])(
    'rejects a hardened step in %s: a bare public key cannot derive it',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).kind).toBe('unknown')
    }
  )

  it.each(['/0h/*', "/<0;1'>/*", '/84h/0h/0h/0/*', '/0/*h'])('marks a bare key with the hardened step %s with a hint', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`)).toEqual({
      kind: 'unknown',
      value: `${XPUB}${suffix}`,
      hint: 'hardened',
    })
  })

  it('keeps the hardened hint when the path ends in a slash being typed', () => {
    expect(classifyInput(`${XPUB}/84h/`).hint).toBe('hardened')
    expect(classifyInput(`${XPUB}/84h//`).hint).toBeUndefined()
    expect(classifyInput(`${XPUB}/`).hint).toBeUndefined()
    expect(classifyInput(`${XPUB}/0/`).hint).toBeUndefined()
  })

  it.each(['/84h/<', '/84h/<0', '/84h/<0;', '/84h/<0;1'])(
    'keeps the hardened hint while the group in %s is still open',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).hint).toBe('hardened')
    }
  )

  it.each(['/<', '/<0;1', '/0/<0;'])('gives no hint for an open group %s with no hardened step', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).hint).toBeUndefined()
  })

  it('gives no hint for other unrecognized input', () => {
    expect(classifyInput(`${XPUB}/*/0`).hint).toBeUndefined()
    expect(classifyInput('hello 0h').hint).toBeUndefined()
  })

  it.each(['/0hx', '/0h/*/0', '/<0h;0h>/*', '/<0h;1h>/<2;3>/*', '/2147483648h/*'])(
    'gives no hardened hint when the rest of the path %s is invalid too',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`)).toEqual({ kind: 'unknown', value: `${XPUB}${suffix}` })
    }
  )

  it('gives no hardened hint for a private key or a descriptor', () => {
    expect(classifyInput(`xprv${XPUB.slice(4)}/0h/*`).hint).toBeUndefined()
    expect(classifyInput(`wpkh([a1b2c3d4/84h/0h/0h]${XPUB}/0h/*)`).hint).toBeUndefined()
  })

  it.each(['/*/0', '/<0;1>/*/*', '/*/<0;1>'])('rejects a wildcard before the last step in %s', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).kind).toBe('unknown')
  })

  it.each(['/*', '/0/*', '/<0;1>/*', '/0/5'])('accepts %s, wildcard last or absent', (suffix) => {
    expect(classifyInput(`${XPUB}${suffix}`).kind).toBe('xpub')
  })

  it('leaves hardened steps in a descriptor key origin alone', () => {
    expect(classifyInput(`wpkh([a1b2c3d4/84h/0h/0h]${XPUB}/<0;1>/*)`).kind).toBe('descriptor')
  })

  it('accepts a multipath step after a fixed step', () => {
    expect(classifyInput(`${XPUB}/0/<0;1>/*`).kind).toBe('xpub')
  })

  it.each(['/<0>/*', '/<0;>/*', '/<;1>/*', '/<0;1/*', '/<a;b>/*'])(
    'rejects a malformed multipath suffix %s',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).kind).toBe('unknown')
    }
  )

  it('rejects two multipath groups in one key', () => {
    expect(classifyInput(`${XPUB}/<0;1>/<2;3>/*`).kind).toBe('unknown')
  })

  it.each(['<0;0>', '<1;1>', '<0;1;0>'])('rejects a repeated index in the group %s', (group) => {
    expect(classifyInput(`${XPUB}/${group}/*`).kind).toBe('unknown')
  })

  it('still accepts a valid three-path group', () => {
    expect(classifyInput(`${XPUB}/<0;1;2>/*`).kind).toBe('xpub')
  })

  it.each(['/2147483648/*', '/<0;2147483648>/*', '/<2147483648;0>/*'])(
    'rejects an index of 2^31 or more in %s',
    (suffix) => {
      expect(classifyInput(`${XPUB}${suffix}`).kind).toBe('unknown')
    }
  )

  it('accepts the largest index, 2^31 - 1', () => {
    expect(classifyInput(`${XPUB}/2147483647/*`).kind).toBe('xpub')
  })

  it('rejects invalid base58 characters after the prefix', () => {
    expect(classifyInput(`xpub0OIl${XPUB.slice(8)}`).kind).toBe('unknown')
  })

  it('rejects an implausibly short key', () => {
    expect(classifyInput('xpub123abc').kind).toBe('unknown')
  })
})

describe('classifyInput: private', () => {
  const XPRV = 'xprv' + XPUB.slice(4)

  it.each(['xprv', 'yprv', 'zprv', 'tprv', 'uprv', 'vprv'])(
    'classifies a bare %s key as private',
    (prefix) => {
      const key = prefix + XPUB.slice(4)
      expect(classifyInput(key)).toEqual({ kind: 'private', value: key })
    }
  )

  it('flags a descriptor containing an xprv as private, not descriptor', () => {
    expect(classifyInput(`wpkh(${XPRV}/0/*)`).kind).toBe('private')
  })

  it('flags a descriptor with key origin and tprv as private', () => {
    const tprv = 'tprv' + XPUB.slice(4)
    expect(classifyInput(`wpkh([a1b2c3d4/84h/0h/0h]${tprv}/0/*)#qwer1234`).kind).toBe('private')
  })

  it('does not flag a prv-like run buried inside base58 without a boundary', () => {
    expect(classifyInput(`wpkh(${XPUB.slice(0, 40)}xprv${XPUB.slice(40)})`).kind).toBe('descriptor')
  })
})

describe('classifyInput: descriptor', () => {
  it.each([
    `wpkh(${XPUB}/0/*)`,
    `sh(wpkh(${XPUB}/0/*))`,
    `pkh(${XPUB}/0/*)`,
    `tr(${XPUB}/0/*)`,
    'addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)',
  ])('classifies %s', (desc) => {
    expect(classifyInput(desc)).toEqual({ kind: 'descriptor', value: desc })
  })

  it('classifies a descriptor with key origin and checksum', () => {
    const desc = `wpkh([a1b2c3d4/84h/0h/0h]${XPUB}/0/*)#qwer1234`
    expect(classifyInput(desc).kind).toBe('descriptor')
  })

  it('trims surrounding whitespace', () => {
    const desc = `wpkh(${XPUB})`
    expect(classifyInput(`\n ${desc} `).value).toBe(desc)
  })
})

describe('classifyInput: address', () => {
  it.each([
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx',
    'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080',
    '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
    '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
  ])('classifies %s', (addr) => {
    expect(classifyInput(addr)).toEqual({ kind: 'address', value: addr })
  })

  it('classifies an all-uppercase bech32 address', () => {
    expect(classifyInput('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4').kind).toBe('address')
  })

  it('rejects a legacy-looking string with invalid base58 chars', () => {
    expect(classifyInput('1A1zP1eP5QGefi2DMPTfTL5SLmv7D0OIl').kind).toBe('unknown')
  })
})

describe('classifyInput: unknown', () => {
  it.each(['', '   \n  ', 'hello world', 'deadbeef', '42'])(
    'classifies %j as unknown',
    (text) => {
      expect(classifyInput(text).kind).toBe('unknown')
    }
  )

  it('handles null and undefined', () => {
    expect(classifyInput(null).kind).toBe('unknown')
    expect(classifyInput(undefined).kind).toBe('unknown')
  })
})
