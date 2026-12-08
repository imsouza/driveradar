<p align="center">
  <img src="static/brand/logo-mark.svg" width="88" alt="DriveRadar logo">
</p>

<h1 align="center">DriveRadar</h1>

<p align="center">
  <strong>Posso atualizar meu driver?</strong> — a clear, evidence-backed answer for
  NVIDIA GeForce, AMD Radeon, Intel Arc and Windows 11 updates.<br>
  <a href="https://optlabs.com.br/driveradar/">Web dashboard</a> ·
  <a href="https://optlabs.com.br/driveradar/updates/DriveRadar-Setup.exe">Windows app</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/BRAND.md">Brand</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="static/brand/og-image.png" width="720" alt="DriveRadar">
</p>

## What it does

DriveRadar watches vendor catalogs and 60+ independent sources every hour and answers one
question per vendor with one of four verdicts:

| Verdict | Meaning |
| --- | --- |
| 🟢 **Pode instalar** · *Safe to install* | Mature release, no serious issues reported (or an urgent security fix). |
| 🔵 **Em observação** · *Under observation* | Released < 96 h ago; field reports are being watched before clearing it. |
| 🟠 **Aguarde** · *Wait* | Regressions reported, preview build, hotfix pending, or not enough evidence. |
| 🔴 **Não instale** · *Don't install* | Serious failures confirmed (black screens, boot loops, data loss, recalls). |

Each verdict comes with one plain sentence of *why*, the sources that back it, and — one click
away — the full evidence: Crossover verification breakdown, cited articles, statistical details,
community validation and the version history.

## Cross-verified, deterministic, conservative

- **Cross-verified versions** — every version is confirmed on the vendor's own site and
  corroborated by independent publishers (Crossover score 0–98; syndicated copies count once).
- **Deterministic Risk Evaluation** — Kish effective sample size, Dempster–Shafer belief fusion,
  Weibull field exposure, Wald SPRT and Schmitt-trigger hysteresis produce the authoritative
  verdict. Escalations are immediate; relaxations need sustained clean evidence.
- **AI only narrates** — the LLM pool (Gemini → OpenCode Zen → NVIDIA NIM) writes grounded summaries
  where every claim cites an evidence id. It can never relax the statistical verdict, and
  ungrounded text is never shown.
- **Conservative by default** — missing or stale evidence means *wait*, never *install*;
  fresh releases soak for 96 h.
- **Honest availability** — when a source is down the UI says so ("official source offline ·
  last verified record") instead of inventing data.

## Product surfaces

- **Web dashboard** (`static/`) — verdict-first, 4 languages (pt-BR, en, es, fr), light/dark/system
  themes, browser notifications for new releases, verdict escalations and critical alerts.
- **Windows app** (`desktop/`, Electron) — detects your installed GPU drivers and Windows build,
  compares them with the live verdicts, tray mode, native notifications, auto-updates.
- **Authenticated API** (`api.py`, port 8513) — `X-API-Key` access to the same read models.

## Architecture at a glance

```
radar_core/
  domain/         decision.py (ReleaseDecisionPolicy) · release_key.py · specifications.py
                  reliability.py · state_machine.py · policies.py · models.py · ports.py
  application/    overview_service.py (read models) · reliability_service.py · vote_service.py
  infrastructure/ sqlite_evidence_repo.py · sqlite_vote_repo.py · crypto_tokens.py
                  rate_limiter.py · http_security.py · berrybrain_adapter.py
sources.py  monitor.py  advisor.py  service.py      collection & orchestration
app.py  api.py                                       HTTP interfaces
static/  desktop/                                    clients
```

See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for the decision pipeline, endpoint list and
design patterns (Strategy, Specification, State, Repository, Facade, Circuit Breaker, CQRS read model).

### Main endpoints (`/driveradar` prefix)

| Endpoint | Purpose |
| --- | --- |
| `GET /api/overview?lang=` | Lean first paint (~10 KB): one `decision` per vendor + alerts |
| `GET /api/vendor/{vendor}?lang=` | Full release, AI assessment and compact history |
| `GET /api/history/{vendor}/{version}?lang=` | One historical release with summary |
| `GET /api/sources` | Public source audit |
| `GET /api/data?lang=` | Complete ledger (desktop app; includes `decision`) |
| `GET /health` | Liveness and last collection |

## Security

Hardened container (read-only FS, no capabilities, non-root, file secrets), strict CSP/HSTS,
SSRF-guarded and byte-capped fetching, allow-listed inputs, rate limiting, CSRF + HMAC-signed
community votes with subnet caps, no `innerHTML` anywhere, and a sandboxed Electron renderer.
Details and disclosure policy: **[SECURITY.md](SECURITY.md)**.

## Running

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8512/driveradar/health
```

Secrets are read from files in `.secrets/` (mounted as Docker secrets):
`gemini_api_key`, `opencode_zen_api_key`, `nvidia_api_key`, `vote_hmac_secret`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CACHE_TTL_SECONDS` | `3600` | Collection interval |
| `API_SECRET_KEY` | — | Enables the internal API (503 when unset) |
| `API_ALLOWED_ORIGINS` | `https://optlabs.com.br` | CORS for the internal API |
| `APP_UID` / `APP_GID` | `1001` / `1004` | Non-root container user |
| `GEMINI_MODELS` | see compose | Ordered Gemini model list |
| `OPENCODE_ZEN_MODELS` | see compose | Fallback model list |
| `BERRYBRAIN_API_URL` / `BERRYBRAIN_SERVICE_TOKEN(_FILE)` | — | Optional dossier sidecar |

## Development & tests

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt httpx
.venv/bin/python -m unittest discover -s tests -v
for f in static/js/*.js; do node --check "$f"; done
(cd desktop && npm ci && npm run check && npm audit --audit-level=high)
```

CI (`.github/workflows/ci.yml`) runs all of the above on every push and pull request.
Desktop installers are built by `.github/workflows/release-desktop.yml` when a `v*` tag is pushed
(NSIS setup, portable exe, `latest.yml` for auto-updates served from `/driveradar/updates/`).

## Monetization

Google AdSense Auto Ads (`ca-pub-7513394193260475`) and GA4 run under the CSP; see the
[privacy policy](static/privacidade.html).

---

<sub>DriveRadar by OptLabs. Verdicts are informational; the final decision is always yours.</sub>
