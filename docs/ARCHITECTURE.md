# DriveRadar — Architecture

DriveRadar follows Clean Architecture: dependencies point inward, the domain is pure, and
every client (web, desktop, authenticated API) consumes the same read models.

```
           ┌──────────────── Interfaces ────────────────┐
           │ app.py (public web)   api.py (API key)     │
           │ static/ (web client)  desktop/ (Electron)  │
           └───────────────┬────────────────────────────┘
                           │ read models (JSON)
           ┌───────────────▼──────────── Application ───┐
           │ OverviewProjector      (CQRS query side)   │
           │ ReliabilityEvaluationService (Facade)      │
           │ CommunityValidationService (votes)         │
           └───────────────┬────────────────────────────┘
                           │
           ┌───────────────▼──────────────── Domain ────┐
           │ ReleaseDecisionPolicy  → install/observe/  │
           │                          wait/avoid        │
           │ ReleaseKey (input validation)              │
           │ Specifications · Reliability strategies ·  │
           │ Schmitt-trigger State machine · Policies   │
           └───────────────┬────────────────────────────┘
                           │ ports
           ┌───────────────▼──────────── Infrastructure ┐
           │ SQLite evidence ledger · SQLite votes ·    │
           │ HMAC signer · rate limiter · HTTP security │
           │ BerryBrain sidecar adapter (circuit breaker)│
           └────────────────────────────────────────────┘
  Collection pipeline: sources.py (SourceHub) · monitor.py (vendor scrapers) ·
  advisor.py (AI narrative pool) · service.py (orchestration, snapshot, state store)
```

## The decision pipeline

1. **Collect** — `monitor.py` reads vendor catalogs; `sources.py` audits 60+ feeds with SSRF-safe,
   byte- and time-capped fetches.
2. **Verify** — `service.build_verification` scores version/date agreement (Crossover, 0–98).
3. **Extract evidence** — `DeterministicClaimExtractor` classifies defect/fix claims per clause;
   cross-domain noise is quarantined by `VendorOntologyDomainSpec`.
4. **Evaluate** — `reliability.py` + `state_machine.py`: Kish N_eff, Dempster–Shafer belief,
   Weibull field exposure, Wald SPRT, and Schmitt-trigger hysteresis produce the
   authoritative `scientific_verdict`.
5. **Narrate** — `advisor.py` asks an LLM pool for a grounded summary (every claim must cite an
   evidence id). The LLM can never relax the statistical verdict.
6. **Decide** — `ReleaseDecisionPolicy` (pure, deterministic) collapses everything into one
   user-facing `decision`:

| Field | Meaning |
| --- | --- |
| `verdict` | `install` · `observe` · `wait` · `avoid` |
| `tone` | `safe` · `soak` · `caution` · `danger` (UI color token) |
| `reason_code` | Localizable fallback reason (`soaking`, `preview_build`, `critical_reports`, …) |
| `reason`, `headline`, `key_points` | Advisor text, used **only** when grounded in citations |
| `confidence` | `high` / `medium` / `low` from verification score + freshness |
| `soak` | Day N of 4 and remaining hours while observing |
| `escalation` | Recent verdict worsening (shown for 7 days) |
| `caveat` | `install` with moderate risk (isolated issues) |

Precedence: `scientific_verdict` → advisor (may only escalate to `avoid`) → conservative `wait`.

## HTTP endpoints (public web, prefix `/driveradar`)

| Endpoint | Purpose | Size |
| --- | --- | --- |
| `GET /api/overview?lang=` | First paint: 4 decisions, top alerts, freshness | ~10 KB |
| `GET /api/vendor/{vendor}?lang=` | Full release, assessment, compact history | ~25 KB |
| `GET /api/history/{vendor}/{version}?lang=` | One historical release, AI summary on demand | small |
| `GET /api/sources` | Public source audit list | ~9 KB |
| `GET /api/data?lang=` | Full ledger (desktop app, backwards compatible), now with `decision` | ~400 KB |
| `GET/POST /api/votes`, `/api/vote` | Community validation (CSRF + HMAC + subnet caps) | small |
| `GET /health` | Liveness + last collection | small |

All route parameters go through `ReleaseKey` (vendor allow-list, strict version regex,
language allow-list). Rate limits apply per client IP via `SlidingWindowRateLimiter`.

## Design patterns in use

- **Strategy** — `ReleaseDecisionPolicy`, reliability engines.
- **Specification** — domain ontology & version coherence gates.
- **State** — asymmetric Schmitt-trigger hysteresis.
- **Repository / Port-Adapter** — SQLite ledgers behind domain ports.
- **Facade** — `ReliabilityEvaluationService`.
- **Circuit Breaker** — BerryBrain sidecar adapter.
- **CQRS read model** — `OverviewProjector` (never mutates the canonical snapshot).

## Front-ends

- **Web** (`static/`): vanilla JS, no build step, DOM API + `textContent` only (no `innerHTML`),
  theme applied pre-paint by `theme-init.js`, 4 languages in `static/js/i18n.js`.
- **Desktop** (`desktop/`): Electron with `contextIsolation`, strict CSP (`connect-src 'none'`,
  no inline styles), all network in the main process, DPAPI-encrypted voter proof.
