// @vitest-environment jsdom
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import FindingCard from './FindingCard'

afterEach(cleanup)

const A = 'a'.repeat(64)
const B = 'b'.repeat(64)

const clusterMerge = {
  type: 'CLUSTER_MERGE',
  severity: 'HIGH',
  description: 'TX ... merges UTXOs from 2 different funding chains',
  details: {
    txid: 'c'.repeat(64),
    chains: [
      [
        { funding_txid: A, funding_vout: 0, address: 'bcrt1qfirst' },
        { funding_txid: A, funding_vout: 1, address: 'bcrt1qsecond' },
      ],
      [{ funding_txid: B, funding_vout: 3, address: 'bcrt1qthird' }],
    ],
  },
}

// Frozen, so a card that writes to its props fails the test.
const reuse = (signed, atLeast) => Object.freeze({
  type: 'ADDRESS_REUSE',
  severity: 'HIGH',
  description: 'Address bcrt1qreused (receive) reused across 2 transactions',
  details: Object.freeze({
    address: 'bcrt1qreused',
    role: 'receive',
    tx_count: 2,
    signed_inputs: signed,
    signed_inputs_at_least: atLeast,
  }),
})

// Twelve spends, so the card shows ten and counts the rest.
const SPENDS = Object.freeze(Array.from({ length: 12 }, (_, i) => String(i).padStart(64, 'f')))

const manySigned = Object.freeze({
  type: 'MANY_SIGNED_INPUTS',
  severity: 'HIGH',
  description: 'Address bcrt1psigner (receive) has at least 43 coins spent from it, each spend normally signed with the address\'s key or keys: each signature is one more sample for anyone trying to recover a key from a flaw in the device or app that signed',
  details: Object.freeze({
    address: 'bcrt1psigner',
    role: 'receive',
    script_type: 'p2tr',
    one_key: false,
    signed_inputs: 43,
    signed_inputs_at_least: true,
    spend_txids: SPENDS,
    warning_from: 32,
    finding_from: 43,
  }),
  correction: 'Stop reusing this address.',
})

function openCard(finding) {
  render(<FindingCard finding={finding} />)
  fireEvent.click(screen.getByRole('button'))
}

describe('FindingCard', () => {
  it('shows the coins spent as one row, a floor as at least', () => {
    openCard(reuse(3, true))
    expect(screen.getByText('coins spent').nextElementSibling.textContent).toBe('at least 3')
    for (const key of ['signed inputs', 'signed inputs at least']) {
      expect(screen.queryByText(key)).toBeNull()
    }
    cleanup()
    openCard(reuse(3, false))
    expect(screen.getByText('coins spent').nextElementSibling.textContent).toBe('3')
  })

  // What the count is for, then what it is not.
  const WHY_BEFORE_CUTS =
    "Each coin spent from an address is normally signed with the address's key or keys: one key for a P2PKH " +
    'or P2WPKH address, possibly several for others. Each signature made under one key is one more sample for ' +
    'anyone trying to recover that key from a flaw in the device or app that signed. If the signer gives away ' +
    '8 bits of the secret number each signature uses, 32 signatures are enough in theory; if 6 bits, 43. ' +
    'Published attacks on a 6-bit flaw recovered keys from about 52, and a worse flaw needs fewer.'
  const WHY_AFTER_CUTS =
    'A sound signer gives away nothing at any count, but such flaws have come to light only after the ' +
    'signatures were on the chain, sometimes years later, and Stealth cannot tell which device or app signed. ' +
    'This count alone does not show that your key has leaked. The fewer signatures a key has made, the less ' +
    'any flaw, known or not yet found, can cost; an address used once is never in this position.'
  const why = () => screen.getByText('Why it matters').nextElementSibling.textContent

  it('says what the count of signatures is for, then that it alone shows no leak', () => {
    openCard(manySigned)
    expect(why()).toBe(
      `${WHY_BEFORE_CUTS} Stealth's cuts, a warning from 32 coins spent and a finding from 43, are its own ` +
        `choice, taken from those counts: 256 divided by the bits given away. ${WHY_AFTER_CUTS}`,
    )
    // No vendor, version or date in product text, and no unglossed jargon.
    expect(why()).not.toMatch(/advisory|version|\d\.\d|20\d\d|nonce|unsafe|shipped/i)
    expect(screen.getByText('bcrt1psigner')).toBeTruthy()
  })

  it('reads the cuts from the finding, and leaves them out where it has none', () => {
    const rest = Object.fromEntries(
      Object.entries(manySigned.details).filter(([key]) => !key.endsWith('_from')),
    )
    // Other cuts are not Stealth's, and the reason for its own does not hold for them.
    for (const [warning, finding] of [[40, 70], [31, 43], [32, 44]]) {
      openCard({ ...manySigned, details: { ...rest, warning_from: warning, finding_from: finding } })
      expect(why()).toBe(
        `${WHY_BEFORE_CUTS} The cuts here are a warning from ${warning} coins spent and a finding from ` +
          `${finding}. ${WHY_AFTER_CUTS}`,
      )
      cleanup()
    }
    openCard({ ...manySigned, details: rest })
    expect(why()).toBe(`${WHY_BEFORE_CUTS} Stealth's cuts are its own choice. ${WHY_AFTER_CUTS}`)
  })

  it('shows the coins spent as one row and no flag or cut as a row of its own', () => {
    openCard(manySigned)
    expect(screen.getByText('coins spent').nextElementSibling.textContent).toBe('at least 43')
    for (const key of ['one key', 'signed inputs', 'signed inputs at least', 'warning from', 'finding from']) {
      expect(screen.queryByText(key)).toBeNull()
    }
  })

  it('lists the first ten spends and counts the rest', () => {
    openCard(manySigned)
    const items = [...screen.getByText('spends').nextElementSibling.querySelectorAll('li')].map(
      (li) => li.textContent,
    )
    expect(items).toEqual([...SPENDS.slice(0, 10), 'and 2 more'])
  })

  it('gives no reason panel to a type that has none', () => {
    openCard(clusterMerge)
    expect(screen.queryByText('Why it matters')).toBeNull()
  })

  it('shows no coins-spent row for a floor of 0, and shows an exact 0', () => {
    openCard(reuse(0, true))
    for (const key of ['coins spent', 'signed inputs', 'signed inputs at least']) {
      expect(screen.queryByText(key)).toBeNull()
    }
    cleanup()
    openCard(reuse(0, false))
    expect(screen.getByText('coins spent').nextElementSibling.textContent).toBe('0')
  })

  it('lists the inputs of each funding chain under its own heading', () => {
    render(<FindingCard finding={clusterMerge} />)
    fireEvent.click(screen.getByRole('button'))
    const first = screen.getByText('chain 1').parentElement
    const second = screen.getByText('chain 2').parentElement
    expect(first.textContent).toContain('bcrt1qfirst')
    expect(first.textContent).toContain('bcrt1qsecond')
    expect(first.textContent).toContain(`${A.slice(0, 10)}…:1`)
    expect(second.textContent).toContain('bcrt1qthird')
    expect(second.textContent).toContain(`${B.slice(0, 10)}…:3`)
    expect(second.textContent).not.toContain('bcrt1qfirst')
  })

  it('lists every linking input address of a dust coin', () => {
    const parents = Array.from({ length: 7 }, (_, i) => `bcrt1qparent${i}`)
    render(
      <FindingCard
        finding={{
          type: 'DUST',
          severity: 'HIGH',
          description: 'Dust UTXO ... and 2 more are yours, this is small change of your own spend',
          details: { status: 'unspent', origin: 'possibly_own_change', linking_input_addresses: parents },
        }}
      />
    )
    fireEvent.click(screen.getByRole('button'))
    const group = screen.getByText('linking input addresses').parentElement
    for (const address of parents) {
      expect(group.textContent).toContain(address)
    }
    expect(screen.getByText('possibly_own_change')).toBeTruthy()
  })
})
