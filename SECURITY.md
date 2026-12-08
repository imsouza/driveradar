# Security Policy

## Reporting a vulnerability

Please **do not open public issues** for security problems. Report privately through
GitHub's *Security → Report a vulnerability* (private advisory) on this repository.
Include affected component (web, API, desktop), reproduction steps and impact.
We aim to acknowledge within 72 hours and ship a fix or mitigation as fast as possible.

## Security model (summary)

| Layer | Controls |
| --- | --- |
| Container | read-only root FS, `cap_drop: ALL`, `no-new-privileges`, `noexec` tmpfs, memory/PID limits, non-root UID, file-mounted secrets |
| HTTP | HSTS, strict CSP (`object-src 'none'`, `frame-ancestors 'none'`), COOP/CORP, Permissions-Policy, `nosniff` |
| Input | Vendor/version/lang allow-lists (`ReleaseKey`), 512-byte vote bodies, enum-only vote tags (no free text) |
| Abuse | Sliding-window rate limits, CSRF header + `SameSite=Strict`, HMAC-signed time-gated vote tokens, /24 & /64 subnet caps |
| Outbound | SSRF guard (DNS/IP validation incl. redirects), byte and time caps on every fetch |
| AI | Prompt-injection sanitizer; LLM output must cite evidence ids; LLM can never relax a deterministic verdict |
| Web client | DOM API + `textContent` only (no `innerHTML`), external links `noopener noreferrer`, URL scheme allow-list |
| Desktop | `contextIsolation`, renderer CSP `connect-src 'none'`, no inline styles, navigation/popups denied, DPAPI-encrypted voter proof, pinned HTTPS update origin |

## Supported versions

Only the latest web deployment and the latest desktop release receive fixes.
