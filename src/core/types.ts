export type PatternGroup = 'devsec' | 'fintech' | 'corporate' | 'civic' | 'gov_cui' | 'basic'

export type Tier = 'free' | 'pro' | 'enterprise'

export interface Pattern {
  type: string
  group: PatternGroup
  freeTier: boolean
  basic: boolean
  regex: RegExp
  /**
   * Optional match validator.
   *
   * WIDENED (SDK v0.6.0): the signature now matches REFERENCE_dlp.js
   * `(match, offset?, fullText?) => boolean`. Context-free validators
   * (Luhn, IBAN mod-97, Verhoeff, CPF, TFN, VAT-GB, BIP-39) use only the
   * first arg; context-dependent ones (CRYPTO_KEY hash-context gate) use
   * `offset` + `fullText`. The tokenizer passes all three. Older callers
   * that only read `match` remain source-compatible.
   */
  validate?: (match: string, offset?: number, fullText?: string) => boolean
}

export interface SanitizeResult {
  sanitized: string
  count: number
  matches: Array<{
    type: string
    placeholder: string
    original: string
  }>
  /**
   * True when the Exfiltration Shield blocked this input (bulk-paste risk).
   * When blocked, `sanitized` is empty and nothing is relayed — fail closed.
   * Optional so existing callers that don't read it keep compiling.
   */
  blocked?: boolean
}

export interface ViolationEvent {
  type: 'PASTE_INTERCEPTED' | 'COPY_BLOCKED' | 'BULK_COPY_BLOCKED'
  count: number
  patterns: string[]
  timestamp: number
  url?: string
}

/**
 * Result of the Exfiltration Shield bulk-copy check (ported from
 * REFERENCE_dlp.js `_checkExfiltration`). Returned BEFORE any redaction when a
 * bulk-export threshold is tripped (>=3 SSN, >=5 Luhn-valid CC, >=20 email).
 */
export interface ExfiltrationResult {
  blocked: boolean
  errorCode: 'BULK_EXFILTRATION_RISK'
  matchCount: number
  categories: Array<'bulk_ssn' | 'bulk_credit_card' | 'bulk_email'>
}

export interface SafePasteConfig {
  licenseKey?: string
  tier?: Tier
  /** Pattern types (`US_SSN`) and/or groups (`fintech`). Omit for all of the tier. */
  enabledPatterns?: string[]
  onViolation?: (event: ViolationEvent) => void
  webhookUrl?: string
  /**
   * Exfiltration Shield toggle (ported from the browser `exfiltrationShield`
   * shield). Default ON. When true, Tokenizer.sanitize() runs the bulk-copy
   * check first and throws ExfiltrationBlockedError if a threshold is tripped.
   */
  exfiltrationShield?: boolean
}

export interface SafePasteContextValue {
  sanitize: (text: string) => SanitizeResult
  vault: VaultInterface
  config: SafePasteConfig
  stats: {
    totalRedacted: number
    sessionCount: number
  }
}

export interface VaultInterface {
  store(type: string, value: string): string
  resolve(token: string): string | null
  clear(): void
  size(): number
  keys(): string[]
}
