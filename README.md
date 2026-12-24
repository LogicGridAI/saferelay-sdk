# @logicgridai/saferelay-sdk

Zero-trust DLP primitives and React helpers for paste-time redaction of secrets and regulated identifiers. Same local engine as SafeRelay Browser Relay, Desktop, and CLI — **8 shields, 69 pattern types**, all redaction on-device.

[![npm](https://img.shields.io/npm/v/@logicgridai/saferelay-sdk)](https://www.npmjs.com/package/@logicgridai/saferelay-sdk)
[![License](https://img.shields.io/badge/license-PROPRIETARY-red)](https://saferelay.ai)

## Install

```bash
npm install @logicgridai/saferelay-sdk react react-dom
```

## Usage

Wrap your app with `SafeRelayProvider`, then use `SafeInput` / `SafeTextArea` or the `useSafeRelay()` hook for programmatic sanitization.

```tsx
import { SafeRelayProvider, SafeInput, SafeTextArea } from '@logicgridai/saferelay-sdk'

function App() {
  return (
    <SafeRelayProvider
      tier="pro"
      licenseKey={process.env.REACT_APP_SAFERELAY_KEY}
    >
      {/* SafeInput and SafeTextArea redact on paste (not typing or drag-and-drop) */}
      <SafeInput placeholder="Paste anything safely..." />
      <SafeTextArea placeholder="Logs, configs, API responses..." />
    </SafeRelayProvider>
  )
}
```

## Programmatic sanitization

```tsx
import { useSafeRelay } from '@logicgridai/saferelay-sdk'

function MyComponent() {
  const { sanitize, vault } = useSafeRelay()

  const handleSubmit = (text: string) => {
    const { sanitized, count, matches, blocked } = sanitize(text)
    if (blocked) {
      // Exfiltration Shield tripped — bulk sensitive data was NOT relayed.
      return
    }
    // sanitized: "OPENAI_KEY=sk-proj-abc" → "OPENAI_KEY=[OPENAI_KEY_1]"
    // count: number of redactions
    // matches: array of { type, placeholder, original }
    console.log(`Redacted ${count} sensitive values`)
    sendToAI(sanitized) // safe to send
  }
}
```

## Choosing what to redact

Patterns are organized into groups: `devsec`, `fintech`, `corporate`, `civic`, and `gov_cui`.
Enable only the groups (or specific types) your app needs via `enabledPatterns`:

```tsx
<SafeRelayProvider
  tier="pro"
  licenseKey={process.env.REACT_APP_SAFERELAY_KEY}
  enabledPatterns={['fintech', 'corporate']}  // e.g. a FinTech app
>
```

You can also work directly with the registry:

```ts
import { THREAT_PATTERNS, FREE_PATTERNS, PRO_PATTERNS, PATTERN_TYPES } from '@logicgridai/saferelay-sdk'

const fintechOnly = THREAT_PATTERNS.filter(p => p.group === 'fintech')
console.log(PATTERN_TYPES) // ['IP', 'OPENAI_KEY', 'AWS_KEY', ...]
```

## Exfiltration Shield (bulk-paste protection)

Beyond per-value redaction, the SDK blocks **bulk exports** — a sign someone is dumping
a dataset rather than pasting a snippet. Thresholds match SafeRelay Desktop: **≥3 SSNs,
≥5 Luhn-valid credit cards, or ≥20 email addresses** in a single input.

When tripped, `SafeInput` and `SafeTextArea` drop the paste and call `onSanitized` with
`blocked: true`. `sanitize()` returns `{ blocked: true, sanitized: '' }` through the React
provider (nothing is relayed), and fires a `BULK_COPY_BLOCKED` violation event. Working
with the `Tokenizer` directly, it throws `ExfiltrationBlockedError`:

```ts
import { Tokenizer, ExfiltrationBlockedError } from '@logicgridai/saferelay-sdk'

try {
  tokenizer.sanitize(bulkText)
} catch (err) {
  if (err instanceof ExfiltrationBlockedError) {
    console.warn('Bulk export blocked:', err.result.categories, err.result.matchCount)
  }
}
```

The shield is on by default; disable it per provider with `exfiltrationShield={false}`.

## Named API key labels

Each provider gets its own placeholder type — making redacted output self-documenting:

| Input | Placeholder |
|-------|-------------|
| `sk-proj-abc...` | `[OPENAI_KEY_1]` |
| `sk-ant-abc...` | `[ANTHROPIC_KEY_1]` |
| `AKIA1234ABCD` | `[AWS_KEY_1]` |
| `wJalrX...` (bare secret) | `[AWS_SECRET_1]` |
| `ghp_abc123` | `[GITHUB_PAT_1]` |
| `github_pat_abc` | `[GITHUB_PAT_FG_1]` |
| `xoxb-abc...` | `[SLACK_KEY_1]` |
| `hooks.slack.com/...` | `[SLACK_WEBHOOK_1]` |
| `AIzaXXX...` | `[GEMINI_KEY_1]` |
| `sk_live_abc` | `[STRIPE_KEY_1]` |
| `GOCSPX-abc...` | `[GOOGLE_OAUTH_1]` |
| `dckr_pat_abc...` | `[DOCKER_KEY_1]` |
| `npm_abc...` | `[NPM_TOKEN_1]` |
| `SG.abc.xyz` | `[SENDGRID_KEY_1]` |
| `SKabc...` | `[TWILIO_KEY_1]` |
| `Bearer eyJ...` | `[BEARER_1]` |

## Context-aware Nigerian identifiers

NIN and BVN are both 11-digit numbers and can't be told apart by length alone.
The SDK uses the surrounding label to assign the correct type, and preserves the label:

```text
"BVN: 12345678901"           → "BVN: [NG_BVN_1]"
"NIN: 12345678901"           → "NIN: [NG_NIN_1]"
"National ID 12345678901"    → "National ID [NG_NIN_1]"
```

A bare, unlabeled 11-digit number is still redacted (as `[NG_NIN_1]`) so nothing leaks —
it just receives a generic label when no context is present.

## What gets redacted (69 types, 8 shields)

Free tier covers developer secrets; Pro adds regulated PII, corporate, civic, and Gov/CUI identifiers.
All national-ID patterns are checksum-validated (Luhn, mod-97 IBAN, Verhoeff Aadhaar, CPF, TFN, UK VAT)
to minimize false positives.

| Pattern | Group | Free | Pro |
|---------|-------|------|-----|
| IPv4 addresses | devsec | ✓ | ✓ |
| OpenAI / Anthropic / Gemini keys | devsec | ✓ | ✓ |
| AWS access keys + secret keys | devsec | ✓ | ✓ |
| GitHub PAT / fine-grained / OAuth | devsec | ✓ | ✓ |
| Slack tokens + webhook URLs | devsec | ✓ | ✓ |
| Google OAuth credentials | devsec | ✓ | ✓ |
| Stripe secret + publishable keys | devsec | ✓ | ✓ |
| Docker / npm / Twilio / SendGrid tokens | devsec | ✓ | ✓ |
| Bearer tokens, generic API keys | devsec | ✓ | ✓ |
| Connection-string credentials | devsec | ✓ | ✓ |
| Bitcoin / Ethereum addresses | devsec | ✓ | ✓ |
| Solana addresses, WIF crypto keys | devsec | ✓ | ✓ |
| Seed phrases (12 / 24 word, BIP-39) | devsec | ✓ | ✓ |
| PEM private keys | devsec | ✓ | ✓ |
| .env file values | devsec | ✓ | ✓ |
| MAC addresses | devsec | — | ✓ |
| 64-char hex crypto keys | devsec | — | ✓ |
| Credit cards (Luhn-validated) | fintech | — | ✓ |
| US SSN | fintech | — | ✓ |
| Email addresses | fintech | — | ✓ |
| EU IBAN (mod-97) | fintech | — | ✓ |
| UK NINO | fintech | — | ✓ |
| Nigeria NIN / BVN / Bank / Phone | fintech | — | ✓ |
| Canada SIN | fintech | — | ✓ |
| India Aadhaar (Verhoeff) / PAN | fintech | — | ✓ |
| South Africa ID | fintech | — | ✓ |
| Australia TFN (checksum) | fintech | — | ✓ |
| Brazil CPF (checksum) | fintech | — | ✓ |
| Singapore NRIC | fintech | — | ✓ |
| Germany Tax ID | fintech | — | ✓ |
| US Green Card | fintech | — | ✓ |
| EIN / DUNS / EU VAT / GB VAT | corporate | — | ✓ |
| GPS coordinates | civic | — | ✓ |
| UNHCR registration IDs | civic | — | ✓ |
| Donor / beneficiary case IDs | civic | ✓ | ✓ |
| **CUI markings & banners** (CUI//SP-*) | **gov_cui** | — | ✓ |
| **DoD contract numbers (PIID)** | **gov_cui** | — | ✓ |
| **CAGE codes, SAM.gov UEI** | **gov_cui** | — | ✓ |
| **DoD ID / EDIPI** | **gov_cui** | — | ✓ |
| **FOUO, NOFORN, REL TO, DIST statements** | **gov_cui** | — | ✓ |
| **ITAR / EAR99 / ECCN export controls** | **gov_cui** | — | ✓ |
| **.gov / .mil emails, FedRAMP IDs** | **gov_cui** | — | ✓ |
| Custom Protected Terms | customTerms | — | ✓ |

Plus the **Exfiltration Shield** — a bulk-paste threshold block (see above), active in Protected mode.

## What this SDK does not do

It is a guard rail in the user's own browser, not access control. The original values and the
`tier` setting live in the page, where the user can read and change them. To decide who may see
a value, authorize on your server and send the browser only what that user may see.

> **Upgrade to 0.6.2 or later.** Earlier versions could let a blocked bulk paste through as raw
> text. See [CHANGELOG.md](https://github.com/LogicGridAI/saferelay-sdk/blob/main/CHANGELOG.md).

## Core modules

`Vault`, `Tokenizer`, `THREAT_PATTERNS`, and `checkExfiltration` are free of browser APIs and run in Node.js or the browser — use them in CI/CD pipelines, serverless functions, or anywhere React isn't available.

```ts
import { THREAT_PATTERNS, FREE_PATTERNS, PRO_PATTERNS, PATTERN_TYPES } from '@logicgridai/saferelay-sdk'

const freeOnly = THREAT_PATTERNS.filter(p => p.freeTier)
console.log(PATTERN_TYPES.length) // 69
```

## Pricing

Browser extension is free (Chrome; Firefox pending review). Desktop app is free to download; Pro unlocks the heavier shields. See [saferelay.ai](https://saferelay.ai/#pricing) for current plans.

| Plan | Price |
|------|-------|
| Free | $0 — browser & desktop |
| Browser Relay Pro | $6.99/mo or $69/yr |
| Desktop Pro | $9.99/mo or $99/yr |
| SafeRelay Suite (both) | $12.99/mo or $129/yr |
| Founder Lifetime (Browser + Desktop) | $99 one-time — first 100 founders |

## Related packages

- **Browser Extension** — SafeRelay — Local AI DLP (Chrome; Firefox pending)
- **Desktop app** — [saferelay.ai](https://saferelay.ai) (Windows)
- **Python CLI** — [`pip install saferelay`](https://pypi.org/project/saferelay/)

## License

PROPRIETARY — LogicGrid AI, LLC — [support@logicgrid.ai](mailto:support@logicgrid.ai)
