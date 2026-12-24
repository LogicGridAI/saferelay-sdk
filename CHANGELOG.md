# Changelog

## 0.6.2 (security)

- **Blocked pastes no longer reach the field.** When the Exfiltration Shield or an engine
  error blocked a paste, `SafeInput` and `SafeTextArea` still let the browser insert the raw text.
- **`enabledPatterns` accepts group names** (`fintech`) as the README showed. Before, group
  names matched nothing and switched protection off without a warning.
- **`exfiltrationShield` on `SafeRelayProvider` now works.** It was ignored.

### Behavior changes

- `onSanitized` is now also called for a blocked paste, with `blocked: true` and `count: 0`.
- An `enabledPatterns` list that selects nothing uses every pattern of the tier and logs a
  console warning. Unknown names are also reported.
- `exfiltrationShield={false}` takes effect. Bulk pastes are then redacted instead of blocked.

No exports, types or placeholder formats changed.
