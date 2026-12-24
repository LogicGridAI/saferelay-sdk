import React, { useCallback, useMemo, useRef, useState } from 'react'
import { Tokenizer, ExfiltrationBlockedError } from '../core/tokenizer'
import { Vault } from '../core/vault'
import type { SafePasteConfig, SanitizeResult, ViolationEvent } from '../core/types'
import { SafePasteContext } from './context'

function tokenizerConfigSignature(
  tier: SafePasteConfig['tier'],
  enabledPatterns: SafePasteConfig['enabledPatterns'],
  licenseKey: SafePasteConfig['licenseKey'],
  exfiltrationShield: SafePasteConfig['exfiltrationShield']
): string {
  return `${tier ?? 'free'}:${exfiltrationShield !== false}:${licenseKey ?? ''}:${(enabledPatterns ?? []).join('\0')}`
}

export function SafeRelayProvider({
  children,
  licenseKey,
  tier = 'free',
  enabledPatterns,
  onViolation,
  webhookUrl,
  exfiltrationShield = true,
}: SafePasteConfig & { children: React.ReactNode }) {
  const vaultRef = useRef<Vault | null>(null)
  if (vaultRef.current == null) {
    vaultRef.current = new Vault()
  }
  const vault = vaultRef.current

  const tokenizerRef = useRef<Tokenizer | null>(null)
  const lastTokenizerSig = useRef<string>('')
  const sig = tokenizerConfigSignature(tier, enabledPatterns, licenseKey, exfiltrationShield)
  if (tokenizerRef.current == null || lastTokenizerSig.current !== sig) {
    lastTokenizerSig.current = sig
    tokenizerRef.current = new Tokenizer(vault, {
      licenseKey,
      tier,
      enabledPatterns,
      onViolation,
      webhookUrl,
      exfiltrationShield,
    })
  }

  const [stats, setStats] = useState({ totalRedacted: 0, sessionCount: 0 })

  const config: SafePasteConfig = useMemo(
    () => ({ licenseKey, tier, enabledPatterns, onViolation, webhookUrl, exfiltrationShield }),
    [licenseKey, tier, enabledPatterns, onViolation, webhookUrl, exfiltrationShield]
  )

  const sanitize = useCallback((text: string): SanitizeResult => {
    const tokenizer = tokenizerRef.current
    if (tokenizer == null) {
      return { sanitized: '', count: 0, matches: [], blocked: true }
    }

    let result: SanitizeResult
    try {
      result = tokenizer.sanitize(text)
    } catch (err) {
      // ── Exfiltration Shield: a bulk-paste block throws here. ──────────────
      // The Tokenizer already fired the BULK_COPY_BLOCKED ViolationEvent via
      // onViolation before throwing, so we must NOT re-fire it. We fail CLOSED:
      // nothing is relayed, no original text is surfaced. We also POST the
      // block to the webhook (the Tokenizer fires onViolation but not the
      // webhook), then return a safe empty result so the host app never
      // receives the raw bulk-sensitive text and the component does not crash.
      if (err instanceof ExfiltrationBlockedError) {
        if (webhookUrl) {
          void fetch(webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(err.violation),
          }).catch(() => {})
        }
        setStats((s) => ({
          totalRedacted: s.totalRedacted,
          sessionCount: s.sessionCount + 1,
        }))
        // Fail closed: return empty sanitized text — the bulk paste is dropped.
        return { sanitized: '', count: 0, matches: [], blocked: true }
      }
      // Any other engine error: fail closed, surface nothing raw.
      return { sanitized: '', count: 0, matches: [], blocked: true }
    }

    if (result.count > 0) {
      setStats((s) => ({
        totalRedacted: s.totalRedacted + result.count,
        sessionCount: s.sessionCount + 1,
      }))
      const patternTypes = [...new Set(result.matches.map((m) => m.type))]
      const violation: ViolationEvent = {
        type: 'PASTE_INTERCEPTED',
        count: result.count,
        patterns: patternTypes,
        timestamp: Date.now(),
        url: typeof window !== 'undefined' ? window.location.href : undefined,
      }
      onViolation?.(violation)
      if (webhookUrl) {
        void fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(violation),
        }).catch(() => {})
      }
    }
    return result
  }, [onViolation, webhookUrl])

  const value = useMemo(
    () => ({
      sanitize,
      vault,
      config,
      stats,
    }),
    [sanitize, vault, config, stats]
  )

  return (
    <SafePasteContext.Provider value={value}>
      {children}
    </SafePasteContext.Provider>
  )
}
