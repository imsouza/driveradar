# Changelog

## 4.0.0 — 2026-12-08 · "Clear answer" redesign

### Product & design
- New **DriveRadar brand**: radar-sweep logo, violet brand palette separated from the four
  verdict colors, favicon/PWA/OG/desktop icon set, brand guide (`docs/BRAND.md`).
- **Verdict-first web dashboard**: each vendor answers "can I install it?" with one of four plain
  verdicts — *Pode instalar*, *Em observação*, *Aguarde*, *Não instale* — plus one sentence of why.
  Technical evidence moved into a detail drawer (Summary · Evidence · History tabs).
- Light / dark / system theme with no flash on load; fully responsive; skeleton loading;
  keyboard-accessible tabs; reduced-motion support; installable PWA manifest.
- Desktop app 2.1.0: brand palette, sidebar logo, verdict-first driver cards sharing the web logic.

### Architecture
- `ReleaseDecisionPolicy` (domain) is the single source of truth for user-facing verdicts;
  web and desktop no longer re-derive risk rules client-side.
- `OverviewProjector` (application, CQRS read model) and new endpoints:
  `/api/overview` (~10 KB first paint instead of ~390 KB), `/api/vendor/{vendor}`, `/api/sources`.
- `ReleaseKey` centralizes route validation for the web app and the authenticated API.
- New CI workflow running the full test suite and syntax checks on every push/PR.

### Fixes
- Critical-reason excerpts were cut at version decimals ("621.47" → "47 está causando…") because
  clause splitting treated the decimal point as a sentence end (domain + advisor).
- Evidence ledger now refreshes title/excerpt on re-observation, so corrected text replaces stale text.
- Syndicated copies of one article (e.g. *TechPowerUp* / *TechPowerUp News*) were cited and counted
  twice; alerts now carry the canonical publisher and citations are de-duplicated by URL.
- Marketing posts that merely mention "security" (severity `info`) no longer appear as security alerts.
- A deterministic *install* verdict could be shown next to an ungrounded "wait for more evidence"
  advisor sentence; ungrounded advisor text is no longer surfaced.
- Web client bypassed HTTP caching with a `?t=` timestamp on every load.
- `.webmanifest` / `.svg` served with explicit MIME types (required under `nosniff`).
