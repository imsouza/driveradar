# DriveRadar — Brand Guide

> **Posso atualizar meu driver?** / *Is it safe to update my driver?*
> One question, one clear answer, every source on the record.

## Positioning

DriveRadar tells gamers and PC users, in seconds, whether a new GPU driver (NVIDIA, AMD,
Intel Arc) or Windows 11 update is safe to install. The brand promise rests on three pillars:

| Pillar | What it means in the product |
| --- | --- |
| **Clarity** | One verdict per vendor. Technical detail lives one click away, never on the first screen. |
| **Trust** | Every verdict is deterministic and cites its sources. AI only summarizes. |
| **Calm** | Conservative by default: when evidence is missing we say *wait*, never *install*. |

## Logo

| Asset | Use |
| --- | --- |
| `static/brand/logo-mark.svg` | Primary mark (≥ 32 px): app icon, header, social |
| `static/brand/favicon.svg` | Simplified mark for 16–32 px (favicon, tray) |
| `static/brand/favicon-alert.svg` | Tray icon with unread alerts (red blip) |
| `static/brand/icon-192.png`, `icon-512.png`, `apple-touch-icon.png` | PWA / touch icons |
| `static/brand/og-image.png` | 1200×630 social share card |
| `desktop/assets/icon.ico`, `icon.png`, `tray*.png` | Windows app icons |

The mark is a radar sweep on a violet squircle. The green **blip** is the "safe release found"
signal. Wordmark: **Drive** in text color + **Radar** in brand violet, set in the UI font, bold,
tracking −0.02em. Keep clear space equal to the blip diameter around the mark; never recolor
the blip, stretch the squircle, or place the mark on a violet background.

## Color

Brand color and verdict colors are intentionally separate: violet is *never* used to signal risk.

| Token | Light | Dark | Role |
| --- | --- | --- | --- |
| `--brand` | `#6247F5` | `#8F7CFF` | Brand, primary buttons, links |
| `--safe` | `#129A4F` | `#3DD68C` | **Pode instalar / Safe to install** |
| `--soak` | `#0A7FD0` | `#4DB3FF` | **Em observação / Under observation** |
| `--caution` | `#C77D00` | `#FFB547` | **Aguarde / Wait** |
| `--danger` | `#DC2F45` | `#FF5C6C` | **Não instale / Don't install** |
| `--bg` | `#F6F7FB` | `#090B12` | Page background |
| `--surface` | `#FFFFFF` | `#11141D` | Cards, drawers |

All text/background pairs meet WCAG AA. Each verdict also has a distinct **icon**
(✓ check, eye, pause, ✕) so color is never the only signal.

## Voice

- Lead with the answer: "Não instale", then one sentence of why.
- Plain words over jargon. "Tela preta e travamentos" — not "regressão de TDR no kernel-mode driver".
- Honest about uncertainty: "Fonte oficial fora do ar · último registro verificado".
- Never alarmist, never promotional. The final decision is always the user's.

## Typography & layout

- UI font: Inter → Segoe UI → system-ui. Tabular numerals for versions and scores.
- Radius scale 8 / 12 / 16 / 22 px; soft shadows; generous whitespace.
- Light, dark and system themes on the web; the desktop keeps curated extra themes.
