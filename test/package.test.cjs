'use strict'
// Runs against a built package: SDK_PATH=<folder holding package.json and dist>.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { JSDOM } = require('jsdom')

const dom = new JSDOM('<body></body>', { url: 'http://localhost' })
for (const k of ['window', 'document', 'HTMLElement', 'Event', 'Node']) global[k] = k === 'window' ? dom.window : dom.window[k]
Object.defineProperty(global, 'navigator', { value: dom.window.navigator, configurable: true })
console.warn = () => {}

const React = require('react')
const { render, fireEvent } = require('@testing-library/react')
const S = require(path.resolve(process.env.SDK_PATH || path.join(__dirname, '..')))

const SSN = 'SSN 123-45-6789'
const BULK = '123-45-6789 234-56-7891 345-67-8912'

/** What ends up in the field, counting the browser's own paste if not prevented. */
function paste(component, text, props) {
  let result = null
  const { container, unmount } = render(
    React.createElement(S.SafeRelayProvider, props,
      React.createElement(component, { onSanitized: (r) => { result = r } })))
  const el = container.querySelector('input,textarea')
  const browserPastes = fireEvent.paste(el, { clipboardData: { getData: () => text } })
  const value = browserPastes ? text : el.value
  unmount()
  return { value, result }
}

for (const name of ['SafeInput', 'SafeTextArea']) {
  test(`${name}: a blocked bulk paste never reaches the field`, () => {
    const { value, result } = paste(S[name], BULK, { tier: 'pro' })
    assert.equal(value, '')
    assert.equal(result.blocked, true)
  })
  test(`${name}: single values are replaced, ordinary text is untouched`, () => {
    assert.equal(paste(S[name], SSN, { tier: 'pro' }).value, 'SSN [US_SSN_1]')
    assert.equal(paste(S[name], 'hello', { tier: 'pro' }).value, 'hello')
  })
  test(`${name}: an engine error blocks the paste`, () => {
    const flag = Object.getOwnPropertyDescriptor(String.prototype, 'normalize')
    String.prototype.normalize = () => { throw new Error('boom') }
    try {
      assert.equal(paste(S[name], SSN, { tier: 'pro' }).value, '')
    } finally {
      Object.defineProperty(String.prototype, 'normalize', flag)
    }
  })
}

test('exfiltrationShield={false} is honoured: values are still redacted', () => {
  const { value } = paste(S.SafeTextArea, BULK, { tier: 'pro', exfiltrationShield: false })
  assert.equal(value, '[US_SSN_1] [US_SSN_2] [US_SSN_3]')
})

test('enabledPatterns accepts groups and types, and never selects nothing', () => {
  const run = (config, text = SSN) => new S.Tokenizer(new S.Vault(), config).sanitize(text).sanitized
  assert.equal(run({ tier: 'pro', enabledPatterns: ['fintech', 'corporate'] }), 'SSN [US_SSN_1]')
  assert.equal(run({ tier: 'pro', enabledPatterns: ['US_SSN'] }), 'SSN [US_SSN_1]')
  assert.equal(run({ tier: 'pro', enabledPatterns: ['EMAIL'] }), SSN)
  assert.equal(run({ tier: 'pro', enabledPatterns: ['fintec'] }), 'SSN [US_SSN_1]')
  assert.match(run({ tier: 'free', enabledPatterns: ['fintech'] }, 'AKIAIOSFODNN7EXAMPLE'), /^\[AWS_KEY_1\]$/)
})

test('public exports of 0.6.1 are all still there', () => {
  for (const k of ['SafeRelayProvider', 'SafePasteProvider', 'SafeInput', 'SafeTextArea', 'useSafeRelay',
    'useSafePaste', 'Tokenizer', 'Vault', 'ExfiltrationBlockedError', 'checkExfiltration',
    'THREAT_PATTERNS', 'FREE_PATTERNS', 'PRO_PATTERNS', 'PATTERN_TYPES', 'normalizeWithMap']) {
    assert.ok(k in S, k)
  }
})
