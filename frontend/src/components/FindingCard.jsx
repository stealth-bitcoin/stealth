import { useState } from 'react'
import styles from './FindingCard.module.css'
import VulnerabilityBadge from './VulnerabilityBadge'

function TxRow({ txid }) {
  if (!txid) return null
  return (
    <div className={styles.txRow}>
      <span className={styles.txLabel}>txid</span>
      <span className={styles.txHash}>{txid.slice(0, 10)}…{txid.slice(-10)}</span>
    </div>
  )
}

function AddressRow({ item }) {
  const { address, role, amount_btc, sats, script_type, ours } = item
  const tag = role ?? (script_type ? `${script_type}${ours != null ? (ours ? ' ·ours' : ' ·ext') : ''}` : null)
  const amount = amount_btc != null ? `${amount_btc} BTC` : sats != null ? `${sats} sats` : null
  return (
    <div className={styles.addrRow}>
      <span className={styles.addrHash}>{address}</span>
      {tag && <span className={styles.addrTag}>{tag}</span>}
      {amount && <span className={styles.addrAmount}>{amount}</span>}
    </div>
  )
}

function AddrGroup({ label, items }) {
  if (!items?.length) return null
  return (
    <div className={styles.listGroup}>
      <div className={styles.groupLabel}>{label}</div>
      {items.map((item, i) => <AddressRow key={i} item={item} />)}
    </div>
  )
}

function StringList({ label, items }) {
  if (!items?.length) return null
  return (
    <div className={styles.listGroup}>
      <div className={styles.groupLabel}>{label}</div>
      <ul className={styles.strList}>
        {items.map((s, i) => <li key={i}>{s}</li>)}
      </ul>
    </div>
  )
}

function ScalarGroup({ data }) {
  const entries = Object.entries(data).filter(([, v]) => typeof v !== 'object')
  if (!entries.length) return null
  return (
    <dl className={styles.kvList}>
      {entries.map(([k, v]) => (
        <div key={k} className={styles.kvRow}>
          <dt className={styles.kvKey}>{k.replace(/_/g, ' ')}</dt>
          <dd className={styles.kvVal}>{String(v)}</dd>
        </div>
      ))}
    </dl>
  )
}

// Most spends a card lists before "and N more".
const MAX_LISTED_TXIDS = 10

function TxidList({ label, txids }) {
  const shown = txids.slice(0, MAX_LISTED_TXIDS)
  const more = txids.length - shown.length
  return (
    <div className={styles.listGroup}>
      <div className={styles.groupLabel}>{label}</div>
      <ul className={`${styles.strList} ${styles.txidList}`}>
        {shown.map((txid) => <li key={txid}>{txid}</li>)}
        {more > 0 && <li>and {more} more</li>}
      </ul>
    </div>
  )
}

// Signatures enough in theory to recover a key from a signer that gives away 8 or 6 bits of the
// secret number (nonce) each signature uses: 256 divided by those bits, rounded up. Stealth's
// default cuts are taken from them.
const THEORY = Object.freeze({ bits8: Math.ceil(256 / 8), bits6: Math.ceil(256 / 6) })

function cutsOf({ warning_from, finding_from }) {
  if (warning_from == null || finding_from == null) return "Stealth's cuts are its own choice."
  const cuts = `a warning from ${warning_from} coins spent and a finding from ${finding_from}`
  if (warning_from === THEORY.bits8 && finding_from === THEORY.bits6) {
    return `Stealth's cuts, ${cuts}, are its own choice, taken from those counts: 256 divided by the bits given away.`
  }
  return `The cuts here are ${cuts}.`
}

// Why a finding of this type matters, by its type, where its details carry no reason: what the
// count is for, then what it is not. 52 is the figure of https://arxiv.org/abs/2612.18307 for a
// 6-bit nonce suffix.
const TYPE_REASONS = {
  MANY_SIGNED_INPUTS: (details) =>
    "Each coin spent from an address is normally signed with the address's key or keys: one key for a P2PKH " +
    'or P2WPKH address, possibly several for others. Each signature made under one key is one more sample for ' +
    'anyone trying to recover that key from a flaw in the device or app that signed. If the signer gives away ' +
    `8 bits of the secret number each signature uses, ${THEORY.bits8} signatures are enough in theory; if 6 bits, ` +
    `${THEORY.bits6}. Published attacks on a 6-bit flaw recovered keys from about 52, and a worse flaw needs fewer. ` +
    `${cutsOf(details)} A sound signer gives away nothing at any count, but such flaws have come to light only ` +
    'after the signatures were on the chain, sometimes years later, and Stealth cannot tell which device or app ' +
    'signed. This count alone does not show that your key has leaked. The fewer signatures a key has made, the ' +
    'less any flaw, known or not yet found, can cost; an address used once is never in this position.',
}

// Read in the reason or in the coins-spent row, never as rows of their own.
const SPENT_FIELDS = ['signed_inputs', 'signed_inputs_at_least', 'one_key', 'warning_from', 'finding_from']

function ReasonPanel({ text, label = 'Why it matters' }) {
  return (
    <div className={styles.reason}>
      <div className={styles.reasonLabel}>{label}</div>
      <p className={styles.reasonText}>{text}</p>
    </div>
  )
}

function DetailsPanel({ details, type }) {
  if (!details || !Object.keys(details).length) return null

  const skip = new Set()
  const parts = []

  const reason = TYPE_REASONS[type]
  if (reason) {
    parts.push(<ReasonPanel key="reason" text={reason(details)} />)
  }

  if (details.txid) {
    parts.push(<TxRow key="txid" txid={details.txid} />)
    skip.add('txid')
  }

  if (typeof details.address === 'string') {
    parts.push(
      <div key="address" className={styles.addrRow}>
        <span className={styles.addrHash}>{details.address}</span>
      </div>
    )
    skip.add('address')
  }

  const addrFields = [
    'our_addresses', 'change_outputs', 'received_outputs',
    'dust_inputs', 'normal_inputs', 'tainted_inputs', 'clean_inputs', 'inputs',
    'linking_input_addresses',
  ]
  for (const f of addrFields) {
    if (Array.isArray(details[f]) && details[f].length) {
      // Some fields list bare address strings rather than address objects.
      const items = details[f].map((item) => (typeof item === 'string' ? { address: item } : item))
      parts.push(<AddrGroup key={f} label={f.replace(/_/g, ' ')} items={items} />)
      skip.add(f)
    }
  }

  if (Array.isArray(details.chains)) {
    details.chains.forEach((inputs, i) => {
      const rows = (Array.isArray(inputs) ? inputs : []).map(({ address, funding_txid, funding_vout }) => ({
        address,
        role: `${String(funding_txid).slice(0, 10)}…:${funding_vout}`,
      }))
      parts.push(<AddrGroup key={`chain-${i}`} label={`chain ${i + 1}`} items={rows} />)
    })
    skip.add('chains')
  }

  for (const f of ['reasons', 'patterns', 'signals', 'script_types']) {
    if (Array.isArray(details[f]) && details[f].length) {
      parts.push(<StringList key={f} label={f} items={details[f]} />)
      skip.add(f)
    }
  }

  if (typeof details.signed_inputs === 'number') {
    const floor = details.signed_inputs_at_least ? 'at least ' : ''
    // "at least 0" says nothing.
    if (details.signed_inputs > 0 || !floor) {
      parts.push(<ScalarGroup key="spent" data={{ coins_spent: `${floor}${details.signed_inputs}` }} />)
    }
    SPENT_FIELDS.forEach((f) => skip.add(f))
  }

  if (Array.isArray(details.spend_txids)) {
    parts.push(<TxidList key="spends" label="spends" txids={details.spend_txids} />)
    skip.add('spend_txids')
  }

  const rest = Object.fromEntries(Object.entries(details).filter(([k]) => !skip.has(k)))
  if (Object.keys(rest).length) {
    parts.push(<ScalarGroup key="kv" data={rest} />)
  }

  return <div className={styles.details}>{parts}</div>
}

function CorrectionPanel({ text }) {
  if (!text) return null
  return (
    <div className={styles.correction}>
      <div className={styles.correctionLabel}>How to fix</div>
      <p className={styles.correctionText}>{text}</p>
    </div>
  )
}

export default function FindingCard({ finding }) {
  const [open, setOpen] = useState(false)

  return (
    <div className={styles.card}>
      <button className={styles.header} onClick={() => setOpen(o => !o)}>
        <div className={styles.left}>
          <VulnerabilityBadge type={finding.type} severity={finding.severity} />
          <span className={styles.description}>{finding.description}</span>
        </div>
        <span className={`${styles.chevron} ${open ? styles.open : ''}`}>›</span>
      </button>
      {open && (
        <>
          <DetailsPanel details={finding.details} type={finding.type} />
          <CorrectionPanel text={finding.correction} />
        </>
      )}
    </div>
  )
}
