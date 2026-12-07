# DriveRadar

Cross-verified release tracker for **NVIDIA GeForce**, **AMD Radeon**, **Intel Arc**, and **Windows 11** updates with deterministic risk scoring, AI technical interpretation, Web dashboard, and Windows Desktop notifications.

## Data Verification & Crossover Score

- **Primary source verification**: Candidate versions are discovered on official vendor feeds or APIs and cross-checked against independent technical publishers.
- **Publisher deduplication**: Multiple URLs belonging to the same organization count once.
- **Boundary-safe matching**: Corroboration requires strict version boundaries and vendor context, preserving exact source URLs.
- **External conflict detection**: Flags trustworthy reports of newer hotfixes or uncatalogued releases not yet promoted in official catalogs.
- **Honest availability**: Community telemetry is never fabricated; collection failures expose `stale` or `unavailable` states while preserving the last verified record.

### Deterministic Confidence Formula (0–98)

- **+72 pts**: Official vendor or authority confirmation
- **+8 pts** per agreeing independent publisher (up to **+24 pts**)
- **-20 pts** per conflicting version report (up to `-50`)
- **-20 pts** if only persisted `stale` data is available
- Capped at **98** (confidence scores confirm version and release date accuracy — never hardware-specific stability)

## Precision Risk Evaluation, Statistical Crossover & Sequential Reliability Engine (`v2.0`)

Each verified release is evaluated by an authoritative mathematical pipeline (`radar_core/domain/reliability.py`, `specifications.py`, `state_machine.py`, `sqlite_evidence_repo.py`) before any LLM narrative synthesis (`advisor.py`, `temperature=0.0`), eliminating post-soak RSS rollover amnesia, stochastic LLM score oscillation, syndication overcounting, and cross-domain entity contamination:

1. **Domain Ontology & Version Coherence Gate (`Specification` Pattern)**: Blocks cross-domain noise (e.g., Intel CPU Hyper-Threading / BIOS advisories polluting Intel Arc GPU drivers; AMD AGESA / EPYC polluting Radeon Adrenalin; NVIDIA GB200 / H100 polluting GeForce; M365 / Exchange polluting Windows Client) and deterministically extracts causal claims (`introduces_defect`, `fixes_defect`, `routine_known_issue`, `release_confirmation`) directly from primary & independent source documents.
2. **Persistent Provenance Evidence Ledger (`Repository` Pattern, WAL SQLite)**: Persists every admitted and quarantined claim (`cache/evidence_ledger.sqlite3`) across RSS 20-item FIFO rollovers and container restarts so Day-1 incidents are never forgotten on Day 4.
3. **Syndication De-Correlation & Kish Effective Sample Size ($N_{\text{eff}}$)**: Clusters copied headlines via Jaccard token similarity ($J \ge 0.55$, geometric decay $\gamma_j = 0.35^{j-1}$; Dong, Berti-Équille & Srivastava 2009) and computes Kish's (1965) Effective Sample Size $N_{\text{eff}} = (\sum w_i)^2 / \sum w_i^2$.
4. **Dempster-Shafer / Yager Epistemic Belief Fusion & Weibull Field Exposure**: Separates epistemic ignorance $U = m(\Theta)$ on fresh releases from inter-source conflict $K$ (Dempster 1967; Shafer 1976; Yager 1987), modulated by a Weibull delayed post-release field discovery curve $F(t) = 1 - \exp(-(t/84)^{1.6})$ (Weibull 1951).
5. **Wald Sequential Probability Ratio Test (SPRT) & Empirical Bernstein 95% Interval**: Accumulates Dawid-Skene tier TPR/FPR log-likelihood ratios $\Lambda_n$ against Wald bounds $A = +\ln((1-\beta)/\alpha) \approx +2.944$, $B = \ln(\beta/(1-\alpha)) \approx -2.944$ ($\alpha = \beta = 0.05$; Wald 1945), paired with Empirical Bernstein 95% lower-confidence bounds (`evidence_support_not_probability`; Audibert et al. 2009; Maurer & Pontil 2009).
6. **Asymmetric Schmitt-Trigger Hysteresis & Zero-Failure Soak Qualification (`State` Pattern)**: Escalations (`observe/wait → do_not_install`) fire immediately; downward relaxations require clearing a `20–22 pt` Schmitt deadband across `3` consecutive confirmation cycles, and **any** unresolved defect claim in the SQLite ledger blocks `96h` soak graduation to `install`. Per-vendor evidence fingerprints isolate LLM cache entries so updates to one vendor never re-roll unchanged vendors.
7. **BerryBrain (`imsouza/berrybrain`) Cognitive Architecture & Headless Sidecar (`Adapter + Circuit Breaker` Pattern)**: Embeds BerryBrain v1.5's 5 Core Architectural Invariants natively and optionally syncs PROV-O Markdown Release Dossiers to a BerryBrain REST API v1 instance (`BERRYBRAIN_API_URL`, `BERRYBRAIN_SERVICE_TOKEN_FILE`) with `base_content_hash` optimistic concurrency, zero-redirect bearer protection, and a 3-failure Circuit Breaker.

| State / Risk Level | Score | Enforced Action | Triggers |
| :--- | :--- | :--- | :--- |
| **Critical** | `80–100` | **`do_not_install`** (Red alert badge) | Hardware damage (e.g., excessive SSD writes / overheating / bricking), filesystem or data corruption, boot loops, corroborated black screens / signal loss (`>= 2` independent publishers or vendor note), official recall, or active unmitigated critical flaw |
| **High** | `55–79` | `wait` | Widespread functional regressions, single-source severe regression reports under investigation, or newer official hotfix pending |
| **Moderate** | `25–54` | `wait` / `install` | Localized known issues (1–2 specific games/apps) or optional/Preview builds without critical risk |
| **Observing (Soak)** | `0–24` | **`observe`** (Blue soak badge) | Clean release `< 96h` (`4 days`) old soaking for post-launch field telemetry before `install` is unlocked (urgent `Patch Tuesday (B)` / `Out-of-Band` security fixes bypass quarantine when clean) |
| **Low (Mature)** | `0–24` | `install` | Mature (`>= 96h`) clean WHQL/GA release, or urgent security patch fixing CVEs with zero regressions |

- **Verdict Transition History & Escalation Alerts**: Every status transition (`observe → do_not_install`, `install → do_not_install`, `observe → install`) is persisted in `verdict_history`. If a previously seen version escalates to `Critical` or `High` days after launch, both the Web dashboard and Windows Desktop app surface a post-release warning banner and fire an urgent notification.

## Clean Architecture & Dual-Track Community Validation

Core domain rules, security policies, and community telemetry live in `radar_core/` following strict Clean Architecture dependency boundaries:

- **`radar_core/domain/`**: GoF `Specification` ontology & version gates (`specifications.py`), GoF `Strategy` statistical engines — Dong-Kish $N_{\text{eff}}$, Dempster-Shafer/Yager belief fusion, Empirical Bernstein 95% bounds, Weibull field exposure, and Wald SPRT (`reliability.py`), GoF `State` Asymmetric Schmitt-Trigger Hysteresis (`state_machine.py`), immutable value objects (`VoteCommand`, `CommunityTally`), Wilson lower-bound confidence intervals (`WilsonScoreCalculator`), quorum policies (`CommunityQuorumPolicy`), SSRF destination policies (`SafeExternalUrlPolicy`), and LLM prompt-injection sanitizers (`PromptInjectionSanitizer`).
- **`radar_core/application/`**: `ReliabilityEvaluationService` (`Facade` orchestrating statistical crossover & PROV-O Markdown Release Dossiers) and `CommunityValidationService` (signed voter proofs, time-gated challenge tokens, `/24` IPv4 & `/64` IPv6 subnet Sybil caps, and Dual-Track snapshot enrichment).
- **`radar_core/infrastructure/`**: Persistent WAL-mode SQLite Evidence Ledger (`SqliteEvidenceLedgerRepository`), Headless BerryBrain API v1 Sidecar with Circuit Breaker (`BerryBrainSidecarAdapter`), WAL-mode SQLite community persistence (`SqliteVoteRepository`), HMAC-SHA256 token signing & monthly-rotated privacy hashes (`HmacTokenSigner`), bounded sliding-window rate limiting (`SlidingWindowRateLimiter`), and HTTP security headers / streaming byte caps (`http_security.py`).

### Dual-Track / Zero-Override Invariant

Users on both **Web** and **Windows Desktop** can validate Drivers/KBs (*Makes sense* vs. *Doesn't make sense* with structured enum tags: `false_positive`, `works_fine`, `black_screen`, `crash_bsod`, `fps_drop`, `install_fail`, `audio_display`) and Security Alerts (*Useful* vs. *False positive*):

- Crowd feedback is projected in a dedicated `community` track (`GET /driveradar/api/votes`, `POST /driveradar/api/vote`) and **never** overrides deterministic Crossover verification scores, **never** bypasses the 96-hour soak quarantine, and **never** downgrades confirmed `Critical` (`do_not_install`) verdicts.
- Zero free-text user input is accepted or rendered, eliminating stored XSS and LLM prompt-injection vectors.

## Security Hardening

- **Container Isolation**: `read_only: true` root filesystem, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `noexec` `/tmp` tmpfs, memory/PID limits, and file-mounted Docker secrets (`chmod 600`).
- **HTTP & Network Defense**: Strict `HSTS`, `CSP` (`object-src 'none'`, `frame-ancestors 'none'`), `COOP`, `CORP`, `Permissions-Policy`, SSRF DNS/IP destination validation, streaming byte/time caps, CSRF header + `SameSite=Strict` cookie checks, and Nginx payload caps (`client_max_body_size 16k`).
- **Electron Desktop Hardening**: Renderer `style-src 'self'` & `connect-src 'none'` CSP (zero inline styles/scripts), denied navigation/popups/permissions, immutable official HTTPS API & auto-updater origins, and OS-encrypted voter proofs via Windows DPAPI (`safeStorage`).

## AI Provider Pool & Failover

Textual assessments and historical release summaries use a JSON-validated failover pool grounded strictly in collected evidence IDs:

1. **Google Gemini API** (`GEMINI_API_KEY_FILE`, default `/run/secrets/gemini_api_key`)
2. **OpenCode Zen** free models (optional fallback)
3. **NVIDIA NIM** (optional fallback)
4. Last valid persisted analysis if all upstream providers are temporarily unavailable

## Multilingual & Theme Support

- **4 Languages (`pt-BR`, `en`, `es`, `fr`)**: Complete translation across the Web dashboard, Desktop app, Windows notifications, system tray menus, Privacy & Terms pages, Crossover score breakdown, and AI assessments + on-demand historical summaries.
- **6 Curated Themes + OS Sync**: `System`, `Graphite (Dark)`, `Light`, `Midnight OLED`, `Nordic`, `Emerald`, and `Sand`.

## History & Browser Alerts

- Preserves up to **24 primarily verified versions** per vendor in a scrollable list (`overflow-y: scroll`).
- Each version exposes channel/OS build, release date, Crossover breakdown, structured release notes, risk classification, and 4-language AI summaries (enriched automatically in the background and on demand).
- Browser **Alert settings** request notification permission for new releases and relevant security alerts.

## Windows Desktop App (`desktop/`)

Minimalist Electron client for Windows 10/11 located in `desktop/`:

- **Local PC Hardware & OS Scanner (`system_probe.js`)**: Read-only detection of installed **NVIDIA**, **AMD Adrenalin**, **Intel Arc**, and **Windows 10/11 Build + KB** versions on the user's machine via CIM/Registry, cross-comparing installed builds against live and historical risk verdicts in the sidebar and driver cards.
- **Analytics Dashboard**: Dedicated vector SVG telemetry view tracking 12-version Risk Score evolution (`0–100`), Known Issues vs. Fixes, Alert Severity & Defect Taxonomy, Vendor Reliability Scorecard, and Crossover network tier latency.
- **System Tray Background Mode**: Minimize or close to the tray (`--hidden`), optional Windows sign-in autostart, and visual unread alert indicator.
- **Native Windows Notifications**: Per-vendor toggles, Beta/Preview filter, external hotfix conflict alerts, security severity threshold, quiet hours, and **automatic app update notifications** (`available` and `downloaded` ready-to-install prompts).
- **Auto-Updates**: Powered by `electron-updater` using the `generic` HTTPS provider pointing to `https://optlabs.com.br/driveradar/updates/` (serving `./releases:/app/releases:ro`).
- **CI Releases**: [.github/workflows/release-desktop.yml](.github/workflows/release-desktop.yml) compiles `DriveRadar-Setup-*.exe` (NSIS installer), `.blockmap`, `latest.yml`, and `DriveRadar-Portable-*.exe` on `windows-latest` whenever a `v*` tag is pushed.

## Sources & Advertising

- `sources.py` monitors **55+ independent security authorities, research teams, vendor feeds, and hardware publications**.
- Google AdSense Auto Ads (`ca-pub-7513394193260475`) and `/ads.txt` are served under a strict Content Security Policy with zero `innerHTML` usage.

## Running with Docker

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8512/driveradar/health
```

Optional environment variables:

- `CACHE_TTL_SECONDS`: Collection interval in seconds (default `3600`).
- `API_SECRET_KEY`: Enables internal API endpoints on port `8513` (returns `503` if unset).
- `API_ALLOWED_ORIGINS`: Allowed CORS origins for the internal API.
- `APP_UID` / `APP_GID`: Non-privileged container user IDs.
- `GEMINI_API_KEY_FILE`: Path to Gemini secret file (default `/run/secrets/gemini_api_key`).
- `VOTE_HMAC_SECRET_FILE`: Path to HMAC secret file signing anonymous voter proofs and monthly subnet salts (default `/run/secrets/vote_hmac_secret`).
- `GEMINI_MODELS`: Comma-separated ordered list of Gemini model IDs.
- `OPENCODE_ZEN_MODELS` / `OPENCODE_ZEN_API_KEY_FILE`: Optional OpenCode Zen fallback settings.
- `NVIDIA_API_KEY_FILE`: Optional NVIDIA NIM fallback secret path.
- `BERRYBRAIN_API_URL`: Optional BerryBrain v1.5 Headless Sidecar base URL (e.g. `http://127.0.0.1:8000`) for PROV-O Markdown Release Dossier synchronization.
- `BERRYBRAIN_SERVICE_TOKEN` / `BERRYBRAIN_SERVICE_TOKEN_FILE`: Optional BerryBrain owner-issued `ServiceBearer` token (or secret file path).

## Testing

```bash
.venv/bin/python -m unittest discover -s tests -v
node --check static/js/i18n.js && node --check static/js/votes.js && node --check static/js/app.js && node --check static/js/legal.js
(cd desktop && npm run check && npm audit --audit-level=high)
docker compose config -q
```
