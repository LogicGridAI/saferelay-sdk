import type { Pattern, SafePasteConfig, SanitizeResult, ViolationEvent, ExfiltrationResult } from './types'
import { THREAT_PATTERNS, checkExfiltration, normalizeWithMap } from './patterns'
import type { Vault } from './vault'

/**
 * `enabledPatterns` entries may be pattern types (`US_SSN`) or groups
 * (`fintech`). A list that selects nothing (a misspelling, or a Pro group on
 * the free tier) must not switch protection off, so the tier's full set is used.
 */
function getActivePatterns(config: SafePasteConfig): Pattern[] {
  const tier = config.tier ?? 'free'
  let list = [...THREAT_PATTERNS]
  if (tier === 'free') {
    list = list.filter((p) => p.freeTier && p.basic)
  }
  const enabled = config.enabledPatterns
  if (enabled && enabled.length > 0) {
    const allow = new Set(enabled)
    const unknown = enabled.filter((e) => !THREAT_PATTERNS.some((p) => p.type === e || p.group === e))
    if (unknown.length > 0) {
      warnOnce(`enabledPatterns has unknown entries: ${unknown.join(', ')}`)
    }
    const selected = list.filter((p) => allow.has(p.type) || allow.has(p.group))
    if (selected.length === 0) {
      warnOnce(`enabledPatterns selects nothing on the "${tier}" tier; using every pattern of this tier`)
      return list
    }
    return selected
  }
  return list
}

const warned = new Set<string>()
function warnOnce(message: string): void {
  if (warned.has(message)) return
  warned.add(message)
  if (typeof console !== 'undefined') console.warn(`SafeRelay: ${message}`)
}

/**
 * Thrown by Tokenizer.sanitize() when the Exfiltration Shield trips a bulk-copy
 * threshold (>=3 SSN, >=5 Luhn-valid CC, >=20 email). Ported from the browser
 * engine's hard-block contract: the relay/paste MUST be blocked, never redacted
 * and relayed. Carries the ExfiltrationResult for the caller.
 */
export class ExfiltrationBlockedError extends Error {
  readonly result: ExfiltrationResult
  readonly violation: ViolationEvent
  constructor(result: ExfiltrationResult) {
    super(`SafeRelay: bulk exfiltration risk blocked (${result.categories.join(', ')}, ${result.matchCount} matches)`)
    this.name = 'ExfiltrationBlockedError'
    this.result = result
    this.violation = {
      type: 'BULK_COPY_BLOCKED',
      count: result.matchCount,
      patterns: result.categories,
      timestamp: Date.now(),
    }
  }
}

export class Tokenizer {
  constructor(
    private readonly vault: Vault,
    private readonly config: SafePasteConfig
  ) {}

  /**
   * Redact DLP matches from `text`, returning the sanitized text plus match
   * metadata. Engine semantics mirror REFERENCE_dlp.js `protectRelayText`:
   *
   *   1. Exfiltration Shield runs FIRST — throws ExfiltrationBlockedError on a
   *      bulk-copy threshold (toggle via config.exfiltrationShield; default ON).
   *   2. NFKC + zero-width normalization with an offset map; detection runs on
   *      the normalized copy, redaction targets the ORIGINAL text.
   *   3. Definition-order precedence with claimed-span overlap suppression
   *      (earlier pattern wins an overlapping original region).
   *   4. Per-type left-to-right match numbering.
   *   5. Right-to-left span application so earlier offsets stay valid.
   *   6. FAIL-CLOSED: any engine error throws rather than relaying raw text.
   *
   * The placeholder string itself still comes from vault.store(type, match)
   * (the SDK's vault owns token minting), preserving the existing vault
   * contract and React-hook integration.
   */
  sanitize(text: string): SanitizeResult {
    if (!text || typeof text !== 'string') {
      return { sanitized: text || '', count: 0, matches: [] }
    }

    // ── 1. Exfiltration Shield — blocks before any redaction ───────────────
    const exfil = checkExfiltration(text, this.config)
    if (exfil) {
      const err = new ExfiltrationBlockedError(exfil)
      if (this.config.onViolation) {
        try { this.config.onViolation(err.violation) } catch { /* fail-closed: still throw */ }
      }
      throw err
    }

    try {
      const active = getActivePatterns(this.config)

      // ── 2. Normalised detection target with offset map ───────────────────
      const { norm, toOrig } = normalizeWithMap(text)

      // ── 3. Collect spans in definition order; suppress overlaps ──────────
      const typeCounts: Record<string, number> = {}
      type Span = { origStart: number; origEnd: number; type: string; original: string }
      const allSpans: Span[] = []
      const claimed: Array<[number, number]> = []

      for (const pat of active) {
        const re = new RegExp(pat.regex.source, pat.regex.flags)
        const patMatches: Array<{ origStart: number; origEnd: number; original: string }> = []
        let m: RegExpExecArray | null

        while ((m = re.exec(norm)) !== null) {
          if (m[0].length === 0) { re.lastIndex++; continue } // zero-length guard

          // Validate against the normalised match + context (widened signature).
          if (pat.validate && !pat.validate(m[0], m.index, norm)) continue

          const normStart = m.index
          const normEnd = m.index + m[0].length
          const origStart = toOrig[normStart]!
          const origEnd = toOrig[normEnd - 1]! + 1

          // Skip if this original region overlaps a higher-priority claim.
          if (claimed.some(([cs, ce]) => origStart < ce && origEnd > cs)) continue

          patMatches.push({ origStart, origEnd, original: text.slice(origStart, origEnd) })
        }

        // Number this pattern's matches left-to-right in document order.
        patMatches.sort((a, b) => a.origStart - b.origStart)
        for (const pm of patMatches) {
          typeCounts[pat.type] = (typeCounts[pat.type] || 0) + 1
          allSpans.push({ origStart: pm.origStart, origEnd: pm.origEnd, type: pat.type, original: pm.original })
          claimed.push([pm.origStart, pm.origEnd])
        }
      }

      // ── 4. Apply replacements right-to-left on the ORIGINAL text ─────────
      // Document-order list (for the returned `matches`) is left-to-right; we
      // apply in reverse so earlier offsets remain valid. The vault mints the
      // placeholder from (type, original match).
      allSpans.sort((a, b) => a.origStart - b.origStart)
      const matches: SanitizeResult['matches'] = []
      const placeholders: string[] = []
      for (const span of allSpans) {
        const placeholder = this.vault.store(span.type, span.original)
        placeholders.push(placeholder)
        matches.push({ type: span.type, placeholder, original: span.original })
      }

      let sanitized = text
      for (let i = allSpans.length - 1; i >= 0; i--) {
        const span = allSpans[i]!
        sanitized = sanitized.slice(0, span.origStart) + placeholders[i]! + sanitized.slice(span.origEnd)
      }

      const count = allSpans.length
      if (count > 0 && this.config.onViolation) {
        try {
          this.config.onViolation({
            type: 'PASTE_INTERCEPTED',
            count,
            patterns: [...new Set(matches.map((x) => x.type))],
            timestamp: Date.now(),
          })
        } catch { /* ignore notification errors */ }
      }

      return { sanitized, count, matches }
    } catch (err) {
      // FAIL-CLOSED: never relay raw text on an engine error.
      if (err instanceof ExfiltrationBlockedError) throw err
      throw new Error('SafeRelay: protection engine error (fail-closed)')
    }
  }
}
