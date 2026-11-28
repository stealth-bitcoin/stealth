// @vitest-environment jsdom
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import InputScreen from './InputScreen'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

afterEach(cleanup)

const XPUB = 'xpub6CatWdiZynkCminahu8Gmr7FAVnQXBTSMaBxn6qmBNkdm9tDkFzWmjmDrLBCQSTa7BHgpEjCXzMTCyDsQLSmcGYJHBB7cTwpqLNRKGP47uw'
const DESC = `wpkh(${XPUB}/0/*)`
const TXID = 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16'

function setup(onAnalyze = vi.fn()) {
  render(<InputScreen onAnalyze={onAnalyze} />)
  return onAnalyze
}

function type(value) {
  fireEvent.change(screen.getByPlaceholderText(/paste a descriptor, xpub, address/i), {
    target: { value },
  })
}

describe('InputScreen', () => {
  it('renders a single textarea accepting all input formats', () => {
    setup()
    expect(screen.getByPlaceholderText(
      'Paste a descriptor, xpub, address, or a list of UTXOs (txid:vout per line)'
    )).toBeTruthy()
  })

  it('shows a Descriptor badge without any birth date field or rescan warning', () => {
    setup()
    type(DESC)
    expect(screen.getByText('Descriptor')).toBeTruthy()
    expect(screen.queryByLabelText(/birth date/i)).toBeNull()
    expect(screen.queryByText(/without a birth date/i)).toBeNull()
  })

  it('never renders a birth date input for xpub or address kinds', () => {
    setup()
    type(XPUB)
    expect(screen.getByText('Extended public key')).toBeTruthy()
    expect(screen.queryByLabelText(/birth date/i)).toBeNull()
    type('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
    expect(screen.getByText('Address')).toBeTruthy()
    expect(screen.queryByLabelText(/birth date/i)).toBeNull()
    expect(screen.queryByText(/without a birth date/i)).toBeNull()
  })

  it('blocks private keys with a red badge and an explicit warning', () => {
    const onAnalyze = setup()
    type('xprv' + XPUB.slice(4))
    expect(screen.getByText('Private key')).toBeTruthy()
    expect(screen.getByText(/never paste private keys.*public xpub/i)).toBeTruthy()
    const button = screen.getByRole('button', { name: /analyze/i })
    expect(button.disabled).toBe(true)
    fireEvent.click(button)
    expect(onAnalyze).not.toHaveBeenCalled()
  })

  it('blocks a descriptor containing an xprv', () => {
    setup()
    type(`wpkh(xprv${XPUB.slice(4)}/0/*)`)
    expect(screen.getByText('Private key')).toBeTruthy()
    expect(screen.getByRole('button', { name: /analyze/i }).disabled).toBe(true)
  })

  it('disables the submit button for unrecognized input', () => {
    setup()
    type('hello world')
    expect(screen.getByText('Not recognized')).toBeTruthy()
    expect(screen.getByRole('button', { name: /analyze/i }).disabled).toBe(true)
  })

  it('submits a descriptor body', () => {
    const onAnalyze = setup()
    type(DESC)
    fireEvent.click(screen.getByRole('button', { name: /analyze/i }))
    expect(onAnalyze).toHaveBeenCalledWith({
      body: { descriptor: DESC },
      kind: 'descriptor',
      text: DESC,
    })
  })

  it('shows an error banner when the error prop is set', () => {
    render(<InputScreen onAnalyze={vi.fn()} error="Scan failed: boom" />)
    expect(screen.getByRole('alert').textContent).toBe('Scan failed: boom')
  })

  // The value the last .errorBanner rule gives a property, comments ignored.
  function bannerValue(property) {
    const css = readFileSync(resolve(__dirname, 'InputScreen.module.css'), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
    let value = null
    for (const [, selectors, body] of css.matchAll(/([^{}]+)\{([^}]*)\}/g)) {
      if (!selectors.split(',').some((sel) => /\.errorBanner$/.test(sel.trim()))) continue
      for (const decl of body.split(';')) {
        const [name, ...rest] = decl.split(':')
        if (name.trim() === property) value = rest.join(':').trim()
      }
    }
    return value
  }

  it('styles the error banner to break a long unbroken token', () => {
    expect(bannerValue('overflow-wrap')).toBe('anywhere')
  })

  it('keeps a word-break fallback on the banner for browsers without overflow-wrap: anywhere', () => {
    expect(bannerValue('word-break')).toBe('break-word')
  })

  it('renders the full error text in the banner element carrying the wrap class', () => {
    const msg = `Scan failed: Invalid descriptor wpkh(tpub${'D'.repeat(100)}/<0;1>/*)`
    render(<InputScreen onAnalyze={vi.fn()} error={msg} />)
    const banner = screen.getByRole('alert')
    expect(banner.textContent).toBe(msg)
    expect(banner.className).toMatch(/errorBanner/)
  })

  it('shows no error banner by default', () => {
    setup()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('accepts and submits a bare tpub with a multipath suffix', () => {
    const onAnalyze = setup()
    const text = `tpub${XPUB.slice(4)}/<0;1>/*`
    type(text)
    expect(screen.getByText('Extended public key')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /analyze/i }))
    expect(onAnalyze).toHaveBeenCalledWith({
      body: { descriptor: text },
      kind: 'xpub',
      text,
    })
  })

  const textarea = () => screen.getByPlaceholderText(/paste a descriptor, xpub, address/i)
  const hardenedHint = () => screen.queryByText(/public key cannot derive hardened steps/i)

  it('explains why a bare key with a hardened step is refused and what to paste instead', () => {
    setup()
    type(`${XPUB}/84h/0h/0h/0/*`)
    expect(screen.getByText('Not recognized')).toBeTruthy()
    const hint = hardenedHint()
    expect(hint).toBeTruthy()
    expect(hint.textContent).toMatch(/if this is your account xpub, drop the hardened steps/i)
    expect(hint.textContent).toContain('xpub.../<0;1>/*')
    expect(hint.textContent).toMatch(/master xpub cannot be scanned this way/i)
    expect(hint.textContent).toMatch(/export the account xpub or descriptor/i)
    expect(hint.textContent).not.toMatch(/key origin/i)
    expect(screen.getByRole('button', { name: /analyze/i }).disabled).toBe(true)
  })

  it('ties the hardened hint to the textarea in a polite live region', () => {
    setup()
    type(`${XPUB}/0h/*`)
    const region = document.getElementById(textarea().getAttribute('aria-describedby'))
    expect(region).toBeTruthy()
    expect(region.getAttribute('aria-live')).toBe('polite')
    expect(region.contains(hardenedHint())).toBe(true)
  })

  it('ties the private key warning to the textarea in a polite live region', () => {
    setup()
    type('xprv' + XPUB.slice(4))
    const region = document.getElementById(textarea().getAttribute('aria-describedby'))
    expect(region.getAttribute('aria-live')).toBe('polite')
    expect(region.textContent).toMatch(/never paste private keys/i)
  })

  it('keeps the live region mounted and describes nothing when there is no message', () => {
    setup()
    type(DESC)
    expect(textarea().getAttribute('aria-describedby')).toBeNull()
    expect(document.querySelector('[aria-live="polite"]')).toBeTruthy()
  })

  it('keeps the hardened hint up while the rest of the path is typed', () => {
    setup()
    const path = '/84h/0h/0h/0/*'
    const start = path.indexOf('h') + 1
    for (let end = start; end <= path.length; end++) {
      type(`${XPUB}${path.slice(0, end)}`)
      expect(hardenedHint(), `after typing ${path.slice(0, end)}`).toBeTruthy()
    }
  })

  it('keeps the hardened hint up while a multipath group is typed after hardened steps', () => {
    setup()
    const path = '/84h/0h/0h/<0;1>/*'
    let shown = false
    for (let end = 1; end <= path.length; end++) {
      type(`${XPUB}${path.slice(0, end)}`)
      if (shown) expect(hardenedHint(), `after typing ${path.slice(0, end)}`).toBeTruthy()
      shown = shown || hardenedHint() !== null
    }
    expect(shown).toBe(true)
  })

  it('drops the hardened hint once the input is fixed', () => {
    setup()
    type(`${XPUB}/0h/*`)
    expect(hardenedHint()).toBeTruthy()
    type(`${XPUB}/<0;1>/*`)
    expect(hardenedHint()).toBeNull()
    expect(screen.getByText('Extended public key')).toBeTruthy()
  })

  it('shows no hardened hint for an xprv or a descriptor', () => {
    setup()
    type(`xprv${XPUB.slice(4)}/0h/*`)
    expect(hardenedHint()).toBeNull()
    type(`wpkh([a1b2c3d4/84h/0h/0h]${XPUB}/<0;1>/*)`)
    expect(hardenedHint()).toBeNull()
  })

  it('shows no hardened-step hint for other unrecognized input', () => {
    setup()
    type('hello world')
    expect(hardenedHint()).toBeNull()
  })

  it('submits a utxos body', () => {
    const onAnalyze = setup()
    type(`${TXID}:0`)
    fireEvent.click(screen.getByRole('button', { name: /analyze/i }))
    expect(onAnalyze).toHaveBeenCalledWith({
      body: { utxos: [{ txid: TXID, vout: 0 }] },
      kind: 'utxos',
      text: `${TXID}:0`,
    })
  })
})
