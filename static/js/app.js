/* DriveRadar web client — v8
 * Verdict-first UI. All risk logic lives on the server (`decision` objects);
 * this file only fetches, renders (DOM API + textContent only) and notifies.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Config
  // ---------------------------------------------------------------------------
  const API = '/driveradar/api';
  const REFRESH_MS = 5 * 60 * 1000;
  const FETCH_TIMEOUT_MS = 15000;
  const ALERTS_COLLAPSED = 4;
  const THEME_KEY = 'driveradar-theme';
  const PREFS_KEY = 'driveradar-alert-preferences-v1';
  const SEEN_KEY = 'driveradar-seen-v2';

  const VENDORS = {
    nvidia: { name: 'NVIDIA GeForce', short: 'NVIDIA', mark: 'NV' },
    amd: { name: 'AMD Radeon', short: 'AMD', mark: 'AMD' },
    intel: { name: 'Intel Arc', short: 'Intel', mark: 'Arc' },
    windows: { name: 'Windows 11', short: 'Windows', mark: 'Win' }
  };
  const ORDER = ['nvidia', 'amd', 'intel', 'windows'];
  const VERDICT_TONE = { install: 'safe', observe: 'soak', wait: 'caution', avoid: 'danger' };
  const VERDICT_ICON = { install: 'check', observe: 'eye', wait: 'pause', avoid: 'x' };
  const SEVERITY_TONE = { critical: 'danger', high: 'caution', medium: 'soak' };
  const NOTIFY_CATEGORIES = [...ORDER, 'vulnerabilities'];

  const I18N = window.DriveRadarI18n;
  const t = (key, vars = null, fallback = '') => I18N.t(key, vars, fallback);

  // ---------------------------------------------------------------------------
  // DOM helpers (safe: textContent only)
  // ---------------------------------------------------------------------------
  const $ = (sel) => document.querySelector(sel);

  function h(tag, attrs = null, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([key, value]) => {
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') el.className = value;
        else if (key === 'dataset') Object.assign(el.dataset, value);
        else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
        else el.setAttribute(key, value === true ? '' : String(value));
      });
    }
    children.flat().forEach((child) => {
      if (child === null || child === undefined || child === false) return;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    });
    return el;
  }

  /** replaceChildren() would stringify null/false as text nodes — filter them first. */
  function fill(el, ...children) {
    el.replaceChildren(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
    return el;
  }

  const ICON_PATHS = {
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    eye: ['M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z', 'M12 9a3 3 0 1 0 0 6 3 3 0 1 0 0-6z'],
    pause: ['M9 6.5v11', 'M15 6.5v11'],
    x: ['M7 7l10 10', 'M17 7L7 17'],
    alert: ['M12 3.5l9.5 16.5h-19L12 3.5z', 'M12 10v4.5', 'M12 17.2v.3'],
    shield: ['M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z', 'M8.5 12l2.5 2.5 4.5-5'],
    download: ['M12 4v11', 'M7 10l5 5 5-5', 'M5 20h14'],
    arrow: ['M5 12h14', 'M13 6l6 6-6 6'],
    sun: ['M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8z', 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4'],
    moon: ['M20.5 13.3A8.5 8.5 0 1 1 10.7 3.5a6.6 6.6 0 0 0 9.8 9.8z'],
    monitor: ['M3 5h18v11H3z', 'M8 20h8', 'M12 16v4'],
    bell: ['M6 9a6 6 0 1 1 12 0c0 6.5 2.5 8.5 2.5 8.5h-17S6 15.5 6 9z', 'M10 21a2 2 0 0 0 4 0'],
    external: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'],
    copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
    file: ['M6 3h8l4 4v14H6z', 'M14 3v4h4']
  };

  function icon(name, strokeWidth = 2) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', String(strokeWidth));
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    (ICON_PATHS[name] || []).forEach((d) => {
      const path = document.createElementNS(ns, 'path');
      path.setAttribute('d', d);
      svg.append(path);
    });
    return svg;
  }

  function verdictIcon(verdict, extraClass = '') {
    return h('span', { class: `vicon ${extraClass}`.trim(), dataset: { tone: VERDICT_TONE[verdict] || 'caution' } },
      icon(VERDICT_ICON[verdict] || 'pause', 2.6));
  }

  function safeUrl(value) {
    try {
      const url = new URL(String(value || ''), window.location.origin);
      if (url.username || url.password) return null;
      return ['https:', 'http:'].includes(url.protocol) ? url.href : null;
    } catch (_) {
      return null;
    }
  }

  function extLink(label, url, className = '') {
    const href = safeUrl(url);
    if (!href) return h('span', { class: className }, label);
    return h('a', { class: className, href, target: '_blank', rel: 'noopener noreferrer' }, label);
  }

  function toast(message) {
    document.querySelectorAll('.toast').forEach((el) => el.remove());
    const el = h('div', { class: 'toast', role: 'status' }, message);
    document.body.append(el);
    setTimeout(() => el.remove(), 2600);
  }

  // ---------------------------------------------------------------------------
  // Formatting
  // ---------------------------------------------------------------------------
  function parseDate(value) {
    if (!value) return null;
    const raw = String(value);
    const date = /^\d{4}-\d{2}-\d{2}$/.test(raw)
      ? new Date(`${raw}T12:00:00Z`)
      : new Date(Number(value) && Number(value) < 1e11 ? Number(value) * 1000 : raw);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function formatDate(value) {
    const date = parseDate(value);
    if (!date) return t('date.unknown');
    return new Intl.DateTimeFormat(I18N.locale(), { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }).format(date);
  }

  function relativeDay(value) {
    const date = parseDate(value);
    if (!date) return '';
    const days = Math.floor((Date.now() - date.getTime()) / 86400000);
    if (days <= 0) return t('date.today');
    if (days === 1) return t('date.yesterday');
    return t('date.daysAgo', { n: days });
  }

  function relativeTime(value) {
    const date = parseDate(value);
    if (!date) return '';
    const minutes = Math.max(0, Math.round((Date.now() - date.getTime()) / 60000));
    if (minutes < 1) return t('time.justNow');
    if (minutes < 60) return t('time.minutesAgo', { n: minutes });
    const hours = Math.round(minutes / 60);
    if (hours < 48) return t('time.hoursAgo', { n: hours });
    return relativeDay(value);
  }

  function verdictLabel(decision) {
    if (!decision) return t('verdict.wait');
    if (decision.verdict === 'install' && decision.caveat) return t('verdict.installCaveat');
    return t(`verdict.${decision.verdict}`);
  }

  function reasonText(decision) {
    return decision?.reason || t(`reason.${decision?.reason_code || 'insufficient_evidence'}`);
  }

  function localizeChannel(channel) {
    const raw = String(channel || '').trim();
    const low = raw.toLowerCase();
    if (low.includes('preview opcional')) return t('channel.previewD');
    if (low.includes('segurança (b)') || low.includes('seguranca (b)')) return t('channel.securityB');
    if (low.includes('emergencial') || low.includes('out-of-band')) return t('channel.outOfBand');
    return raw;
  }

  function confidenceLabel(level) {
    return t(`trust.${['high', 'medium', 'low'].includes(level) ? level : 'low'}`);
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  async function getJson(path) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const response = await fetch(`${API}${path}`, {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        signal: controller.signal
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  const lang = () => encodeURIComponent(I18N.getLang());

  const state = {
    overview: null,
    detailCache: new Map(),
    sources: null,
    alertsExpanded: false,
    drawerVendor: null,
    retryDelay: 30000,
    refreshTimer: null,
    lastLoadedAt: 0
  };

  // ---------------------------------------------------------------------------
  // Hero / status
  // ---------------------------------------------------------------------------
  function renderStatus(mode) {
    const chip = $('#live-chip');
    const text = $('#live-text');
    const data = state.overview;
    if (mode === 'error' && !data) {
      chip.dataset.state = 'error';
      text.textContent = t('status.error');
      return;
    }
    if (!data) {
      chip.dataset.state = 'loading';
      text.textContent = t('status.loading');
      return;
    }
    const collection = data.collection || {};
    const ago = relativeTime(collection.collected_at || data.last_updated);
    const degraded = (collection.failed_sources || []).length > 0 || data.status === 'partial' || mode === 'error';
    chip.dataset.state = degraded ? 'stale' : 'live';
    text.textContent = degraded
      ? t('status.stale', { ago })
      : t('status.live', { ago, count: collection.reachable_sources || '—' });
  }

  function renderSummary() {
    const bar = $('#summary-bar');
    bar.setAttribute('aria-label', t('summary.aria'));
    const drivers = state.overview?.drivers || {};
    fill(bar, ...ORDER.filter((v) => drivers[v]).map((vendor) => {
      const decision = drivers[vendor].decision;
      return h('a', { class: 'summary-pill', href: `#card-${vendor}`, dataset: { tone: VERDICT_TONE[decision.verdict] } },
        verdictIcon(decision.verdict),
        VENDORS[vendor].short,
        h('small', null, verdictLabel(decision)));
    }));
  }

  // ---------------------------------------------------------------------------
  // Verdict cards
  // ---------------------------------------------------------------------------
  function renderSkeletons() {
    fill($('#verdict-grid'), ...ORDER.map(() => h('article', { class: 'vcard vcard--skeleton', 'aria-hidden': 'true' },
      h('div', { class: 'skeleton sk-head' }),
      h('div', { class: 'skeleton sk-verdict' }),
      h('div', { class: 'skeleton sk-line' }),
      h('div', { class: 'skeleton sk-line short' }))));
  }

  function soakBlock(soak) {
    if (!soak) return null;
    return h('div', { class: 'soak', dataset: { tone: 'soak' } },
      h('div', { class: 'soak__row' },
        h('strong', null, t('card.soakDay', { day: soak.day, total: soak.total_days })),
        h('span', null, soak.remaining_hours > 0 ? t('card.soakRemaining', { hours: Math.ceil(soak.remaining_hours) }) : '')),
      h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': soak.progress_pct },
        progressFill(soak.progress_pct)));
  }

  function progressFill(pct) {
    const span = h('span');
    span.style.width = `${Math.max(0, Math.min(100, Number(pct) || 0))}%`;
    return span;
  }

  function escalationBlock(escalation) {
    if (!escalation) return null;
    return h('div', { class: 'escalation', role: 'note' }, icon('alert'),
      t('card.escalated', {
        from: t(`verdict.${escalation.from_verdict}`),
        to: t(`verdict.${escalation.to_verdict}`),
        ago: relativeTime(escalation.changed_at)
      }));
  }

  function verdictBanner(decision, { full = false } = {}) {
    const reason = h('p', { class: 'verdict__reason' }, reasonText(decision));
    return h('div', { class: `verdict${full ? ' verdict--full' : ''}`, dataset: { tone: decision.tone } },
      verdictIcon(decision.verdict),
      h('div', { class: 'verdict__body' },
        h('p', { class: 'verdict__label' }, verdictLabel(decision)),
        reason));
  }

  function trustLine(card) {
    const verification = card.verification || {};
    const count = verification.independent_publishers || 0;
    const conf = confidenceLabel(card.decision.confidence);
    let text = count === 1 ? t('trust.lineOne', { conf }) : t('trust.line', { conf, count });
    if (!card.decision.data_fresh) text = t('trust.stale');
    else if (!count) text = t('trust.none');
    return h('div', { class: 'trust' }, icon('shield'), h('span', null, text));
  }

  function canDownload(card) {
    return ['install', 'observe'].includes(card.decision.verdict) && safeUrl(card.download_link || card.official_url);
  }

  function renderCard(vendor, card) {
    const decision = card.decision;
    const meta = h('p', { class: 'vcard__meta' },
      h('strong', null, t('card.version', { version: card.version })),
      ` · ${formatDate(card.release_date)} (${relativeDay(card.release_date)})`);
    const head = h('div', { class: 'vcard__head' },
      h('span', { class: 'vendor-mark', 'aria-hidden': 'true' }, VENDORS[vendor].mark),
      h('div', { class: 'vcard__title' }, h('h3', null, VENDORS[vendor].name), meta),
      decision.data_fresh ? null : h('span', { class: 'badge badge--warn', title: t('card.staleTitle') }, t('card.stale')));

    const points = (decision.key_points || []).slice(0, 2);
    const actions = h('div', { class: 'vcard__actions' },
      h('button', { class: 'btn btn--secondary btn--sm', type: 'button', onclick: () => openDrawer(vendor) }, t('card.details')),
      canDownload(card)
        ? h('a', { class: 'btn btn--primary btn--sm', href: safeUrl(card.download_link || card.official_url), target: '_blank', rel: 'noopener noreferrer' }, icon('download'), t('card.download'))
        : null);

    return h('article', { class: 'vcard', id: `card-${vendor}`, dataset: { tone: decision.tone }, 'aria-label': `${VENDORS[vendor].name}: ${verdictLabel(decision)}` },
      head,
      verdictBanner(decision),
      escalationBlock(decision.escalation),
      soakBlock(decision.soak),
      points.length ? h('ul', { class: 'points' }, points.map((p) => h('li', null, p))) : null,
      h('div', { class: 'vcard__foot' }, trustLine(card), actions));
  }

  function renderCards() {
    const grid = $('#verdict-grid');
    const drivers = state.overview?.drivers || {};
    fill(grid, ...ORDER.filter((v) => drivers[v]).map((v) => renderCard(v, drivers[v])));
    grid.setAttribute('aria-busy', 'false');
  }

  // ---------------------------------------------------------------------------
  // Alerts
  // ---------------------------------------------------------------------------
  function renderAlerts() {
    const list = $('#alert-list');
    const alerts = state.overview?.security_alerts || [];
    if (!alerts.length) {
      fill(list, h('div', { class: 'empty' }, icon('shield'), t('alerts.empty')));
      return;
    }
    const visible = state.alertsExpanded ? alerts : alerts.slice(0, ALERTS_COLLAPSED);
    const rows = visible.map((alert) => {
      const tone = SEVERITY_TONE[alert.severity] || 'soak';
      const vendors = (alert.vendors || []).filter((v) => VENDORS[v]).map((v) => VENDORS[v].short).join(', ');
      const votes = window.DriveRadarVotes?.renderAlertVoteBar(alert) || null;
      return h('div', { class: 'alert-row' },
        h('span', { class: 'sev', dataset: { tone } }, t(`sev.${alert.severity}`, null, alert.severity)),
        h('div', null,
          extLink(alert.title, alert.link, 'alert-row__title'),
          h('div', { class: 'alert-row__meta' },
            h('span', null, alert.source),
            alert.published_at ? h('span', null, `· ${relativeTime(alert.published_at)}`) : null,
            vendors ? h('span', null, `· ${vendors}`) : null)),
        votes);
    });
    const children = [...rows];
    if (alerts.length > ALERTS_COLLAPSED) {
      children.push(h('div', { class: 'alerts__more' },
        h('button', {
          class: 'btn btn--ghost btn--sm',
          type: 'button',
          onclick: () => { state.alertsExpanded = !state.alertsExpanded; renderAlerts(); }
        }, state.alertsExpanded ? t('alerts.showLess') : t('alerts.showAll', { count: alerts.length }))));
    }
    fill(list, ...children);
  }

  // ---------------------------------------------------------------------------
  // How it works
  // ---------------------------------------------------------------------------
  function renderLegend() {
    fill($('#legend'), ...['install', 'observe', 'wait', 'avoid'].map((verdict) =>
      h('div', { class: 'legend__item', dataset: { tone: VERDICT_TONE[verdict] } },
        verdictIcon(verdict),
        h('div', null, h('strong', null, t(`verdict.${verdict}`)), h('span', null, t(`legend.${verdict}`))))));
  }

  function renderTrustRow() {
    const c = state.overview?.collection || {};
    const interval = Number(c.interval_seconds || 3600);
    const intervalLabel = interval >= 3600 ? t('stat.hours', { n: Math.round(interval / 3600) }) : t('stat.minutes', { n: Math.round(interval / 60) });
    const stats = [
      [c.configured_sources ?? '—', t('stat.configured')],
      [c.reachable_sources ?? '—', t('stat.reachable')],
      [c.independent_publishers ?? '—', t('stat.publishers')],
      [intervalLabel, t('stat.interval')]
    ];
    fill($('#trust-row'), ...stats.map(([value, label]) =>
      h('div', { class: 'stat' }, h('div', { class: 'stat__value' }, value), h('div', { class: 'stat__label' }, label))));
  }

  async function loadSources() {
    const grid = $('#source-grid');
    if (state.sources) return renderSources();
    fill(grid, h('p', { class: 'tech' }, t('sources.loading')));
    try {
      state.sources = await getJson('/sources');
      renderSources();
    } catch (_) {
      fill(grid, h('p', { class: 'form-error' }, t('detail.error')));
    }
  }

  function renderSources() {
    const data = state.sources;
    if (!data) return;
    $('#sources-summary').textContent = t('sources.summary', { ok: data.reachable_sources, total: data.configured_sources });
    fill($('#source-grid'), ...(data.sources || []).map((src) =>
      h('div', { class: 'source-item' },
        h('span', { class: `status-dot${src.reachable ? '' : ' off'}`, 'aria-hidden': 'true' }),
        extLink(src.name, src.url),
        h('small', null, src.tier))));
  }

  // ---------------------------------------------------------------------------
  // Detail drawer
  // ---------------------------------------------------------------------------
  function selectTab(name) {
    document.querySelectorAll('#detail-drawer .tab').forEach((tab) => {
      const active = tab.dataset.tab === name;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
    });
    ['summary', 'evidence', 'history'].forEach((panel) => { $(`#panel-${panel}`).hidden = panel !== name; });
  }

  function textsOf(list) {
    return (Array.isArray(list) ? list : []).map((item) => (typeof item === 'string' ? item : item?.text)).filter(Boolean);
  }

  function pointsBlock(title, items, variant) {
    if (!items.length) return null;
    return h('section', { class: 'block' }, h('h3', null, title),
      h('ul', { class: `points points--${variant}` }, items.map((text) => h('li', null, text))));
  }

  function copyButton(value) {
    return h('button', {
      class: 'btn btn--ghost btn--sm',
      type: 'button',
      onclick: async (event) => {
        try {
          await navigator.clipboard.writeText(value);
          event.currentTarget.textContent = t('detail.copied');
        } catch (_) { /* clipboard unavailable */ }
      }
    }, icon('copy'), t('detail.copy'));
  }

  function renderSummaryPanel(detail) {
    const { driver, decision, assessment } = detail;
    const notes = driver.structured_notes || {};
    const ready = assessment && assessment.status === 'ready';
    const improved = ready ? textsOf(assessment.positive_signals) : [];
    const issues = ready ? textsOf(assessment.risk_signals) : [];
    const kv = h('dl', { class: 'kv' });
    const addKv = (label, value) => { if (value) kv.append(h('dt', null, label), h('dd', null, value)); };
    addKv(t('detail.released'), `${formatDate(driver.release_date)} (${relativeDay(driver.release_date)})`);
    addKv(t('detail.channel'), localizeChannel(driver.channel));
    addKv(t('detail.build'), driver.os_build);
    addKv(t('detail.size'), driver.file_size);
    if (driver.sha256) {
      kv.append(h('dt', null, t('detail.sha')), h('dd', null, h('span', { class: 'mono' }, driver.sha256), ' ', copyButton(driver.sha256)));
    }
    const downloadUrl = safeUrl(driver.download_link || driver.official_url);
    const primaryDownload = ['install', 'observe'].includes(decision.verdict);
    const actions = h('div', { class: 'actions-row' },
      downloadUrl ? h('a', { class: `btn ${primaryDownload ? 'btn--primary' : 'btn--secondary'}`, href: downloadUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('download'), t('detail.download')) : null,
      safeUrl(driver.release_notes_url) ? h('a', { class: 'btn btn--secondary', href: safeUrl(driver.release_notes_url), target: '_blank', rel: 'noopener noreferrer' }, icon('file'), t('detail.notes')) : null,
      safeUrl(driver.source_url) ? h('a', { class: 'btn btn--ghost', href: safeUrl(driver.source_url), target: '_blank', rel: 'noopener noreferrer' }, icon('external'), t('detail.officialPage')) : null);

    fill($('#panel-summary'), 
      verdictBanner(decision, { full: true }),
      escalationBlock(decision.escalation),
      soakBlock(decision.soak),
      h('section', { class: 'block' }, h('h3', null, t('detail.analysis')),
        ready ? h('p', { class: 'lead-text' }, assessment.headline) : null,
        h('p', null, ready ? assessment.summary : t('detail.noAnalysis'))),
      pointsBlock(t('detail.improved'), improved.length ? improved : textsOf(notes.fixed_issues).slice(0, 5), 'good'),
      pointsBlock(t('detail.issues'), issues.length ? issues : textsOf(notes.known_issues).slice(0, 5), 'bad'),
      pointsBlock(t('detail.watch'), ready ? textsOf(assessment.watch_items) : [], 'watch'),
      h('section', { class: 'block' }, h('h3', null, t('detail.file')), kv),
      actions);
  }

  function breakdownLabel(step) {
    const count = Number(step.count || 1);
    if (step.code === 'independent_publishers' || step.code === 'version_conflicts') {
      return t(`breakdown.${step.code}${count === 1 ? '' : 'Plural'}`, { count }, step.label);
    }
    return t(`breakdown.${step.code}`, null, step.label);
  }

  function renderEvidencePanel(detail) {
    const { driver, assessment } = detail;
    const verification = driver.verification || {};
    const score = Number(verification.score || 0);
    const agreements = [...new Map((verification.agreements || []).map((a) => [a.publisher || a.source_name, a])).values()];
    const conflicts = verification.conflicts || [];
    const citations = (assessment?.citations || []).filter((c) => safeUrl(c.url));
    const stats = driver.statistical_crossover || {};

    const meter = h('section', { class: 'block meter' },
      h('h3', null, t('evidence.confidence')),
      h('div', { class: 'meter__top' }, h('span', { class: 'meter__value tabular' }, `${score}%`), h('span', { class: 'meter__label' }, confidenceLabel(detail.decision.confidence))),
      h('div', { class: 'progress' }, progressFill(score)),
      h('p', { class: 'tech' }, t('evidence.confNote')));

    const breakdown = (verification.breakdown || []).length
      ? h('section', { class: 'block' }, h('h3', null, t('evidence.breakdown')),
        h('ul', { class: 'breakdown' }, verification.breakdown.map((step) => {
          const delta = Number(step.delta || 0);
          const cls = step.kind === 'positive' ? 'pos' : step.kind === 'negative' ? 'neg' : 'neu';
          return h('li', null, h('span', null, breakdownLabel(step)), h('span', { class: cls }, `${delta > 0 ? '+' : ''}${delta}`));
        })))
      : null;

    const sources = h('section', { class: 'block' }, h('h3', null, t('evidence.sources')),
      agreements.length
        ? h('div', { class: 'chips' }, agreements.map((a) => extLink(a.publisher || a.source_name, a.url, `chip${a.tier === 'primary' ? ' chip--primary' : ''}`)))
        : h('p', null, t('evidence.none')));

    const conflictBlock = conflicts.length
      ? h('section', { class: 'block' }, h('h3', null, t('evidence.conflicts')),
        h('ul', { class: 'points points--watch' }, conflicts.map((c) => h('li', null, `${c.publisher || c.source_name}: ${c.version} — `, extLink(c.title || c.url, c.url)))))
      : null;

    const citationBlock = citations.length
      ? h('section', { class: 'block' }, h('h3', null, t('evidence.citations')),
        h('div', { class: 'chips' }, [...new Map(citations.map((c) => [c.url, c])).values()].map((c) => extLink(c.publisher || c.title, c.url, 'chip'))))
      : null;

    const voteBar = window.DriveRadarVotes?.renderDriverVoteBar(detail.vendor, driver.version, driver.community) || null;
    const community = voteBar ? h('section', { class: 'block' }, h('h3', null, t('evidence.community')), voteBar) : null;

    const techKv = h('dl', { class: 'kv' });
    const addTech = (label, value) => { if (value !== undefined && value !== null && value !== '') techKv.append(h('dt', null, label), h('dd', { class: 'tabular' }, value)); };
    addTech(t('evidence.risk'), `${detail.decision.risk_score}/100`);
    addTech(t('evidence.neff'), stats.effective_sample_size_n_eff);
    addTech(t('evidence.claims'), stats.admitted_claims);
    addTech(t('evidence.defects'), stats.defect_claims);
    addTech(t('evidence.fixes'), stats.mitigation_claims);
    if (stats.wald_sprt) addTech(t('evidence.sprt'), `${stats.wald_sprt.decision} (Λ=${stats.wald_sprt.llr})`);
    if (stats.weibull_exposure) addTech(t('evidence.exposure'), `${Math.round((stats.weibull_exposure.effective_exposure || 0) * 100)}%`);
    const tech = h('details', { class: 'disclosure tech' }, h('summary', null, t('evidence.tech')), h('div', { class: 'disclosure__body' }, techKv));

    fill($('#panel-evidence'), meter, breakdown, sources, conflictBlock, citationBlock, community, tech);
  }

  async function toggleHistoryItem(vendor, item, container, button) {
    const open = button.getAttribute('aria-expanded') === 'true';
    button.setAttribute('aria-expanded', String(!open));
    if (open) { container.hidden = true; return; }
    container.hidden = false;
    if (container.dataset.loaded) return;
    fill(container, h('p', null, t('history.loading')));
    try {
      const entry = await getJson(`/history/${encodeURIComponent(vendor)}/${encodeURIComponent(item.version)}?lang=${lang()}`);
      const summary = entry.release_summary || {};
      container.dataset.loaded = '1';
      fill(container, 
        summary.headline ? h('p', { class: 'lead-text' }, summary.headline) : null,
        h('p', null, summary.summary || t('history.noSummary')),
        pointsBlock(t('detail.improved'), textsOf(summary.fixed_issues), 'good'),
        pointsBlock(t('detail.issues'), textsOf(summary.known_issues), 'bad'),
        h('div', { class: 'actions-row' },
          safeUrl(entry.release_notes_url) ? h('a', { class: 'btn btn--secondary btn--sm', href: safeUrl(entry.release_notes_url), target: '_blank', rel: 'noopener noreferrer' }, icon('file'), t('detail.notes')) : null,
          safeUrl(entry.official_url) ? h('a', { class: 'btn btn--ghost btn--sm', href: safeUrl(entry.official_url), target: '_blank', rel: 'noopener noreferrer' }, icon('download'), t('card.download')) : null));
    } catch (_) {
      fill(container, h('p', { class: 'form-error' }, t('detail.error')));
    }
  }

  function renderHistoryPanel(detail) {
    const history = detail.history || [];
    if (!history.length) {
      fill($('#panel-history'), h('p', { class: 'empty' }, t('history.empty')));
      return;
    }
    fill($('#panel-history'), h('div', { class: 'history-list' }, history.map((item) => {
      const body = h('div', { class: 'history-item__body', hidden: true });
      const button = h('button', { type: 'button', 'aria-expanded': 'false' },
        item.verdict ? verdictIcon(item.verdict) : h('span', { class: 'vicon vicon--none' }, icon('pause', 2.6)),
        h('span', { class: 'history-item__main' },
          h('span', { class: 'history-item__ver' }, item.version),
          h('span', { class: 'history-item__sub' }, item.headline || localizeChannel(item.channel))),
        h('span', { class: 'history-item__date' }, formatDate(item.date)));
      button.addEventListener('click', () => toggleHistoryItem(detail.vendor, item, body, button));
      return h('div', { class: 'history-item' }, button, body);
    })));
  }

  async function openDrawer(vendor) {
    const card = state.overview?.drivers?.[vendor];
    if (!card) return;
    state.drawerVendor = vendor;
    const drawer = $('#detail-drawer');
    $('#drawer-mark').textContent = VENDORS[vendor].mark;
    $('#drawer-title').textContent = VENDORS[vendor].name;
    $('#drawer-sub').textContent = t('detail.sub', { version: card.version, date: relativeDay(card.release_date) });
    selectTab('summary');
    ['summary', 'evidence', 'history'].forEach((p) => $(`#panel-${p}`).replaceChildren(h('p', { class: 'tech' }, t('detail.loading'))));
    if (!drawer.open) drawer.showModal();
    history.replaceState(null, '', `#${vendor}`);

    const cacheKey = `${vendor}:${I18N.getLang()}:${state.overview.last_updated}`;
    try {
      let detail = state.detailCache.get(cacheKey);
      if (!detail) {
        detail = await getJson(`/vendor/${encodeURIComponent(vendor)}?lang=${lang()}`);
        state.detailCache.set(cacheKey, detail);
      }
      if (state.drawerVendor !== vendor) return;
      renderSummaryPanel(detail);
      renderEvidencePanel(detail);
      renderHistoryPanel(detail);
    } catch (_) {
      fill($('#panel-summary'), h('p', { class: 'form-error' }, t('detail.error')),
        h('button', { class: 'btn btn--secondary', type: 'button', onclick: () => openDrawer(vendor) }, t('common.retry')));
    }
  }

  function closeDrawer() {
    state.drawerVendor = null;
    const drawer = $('#detail-drawer');
    if (drawer.open) drawer.close();
    if (location.hash && VENDORS[location.hash.slice(1)]) history.replaceState(null, '', location.pathname + location.search);
  }

  // ---------------------------------------------------------------------------
  // Theme
  // ---------------------------------------------------------------------------
  const THEME_CYCLE = ['system', 'light', 'dark'];
  const THEME_ICON = { system: 'monitor', light: 'sun', dark: 'moon' };
  const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

  function themePref() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      return THEME_CYCLE.includes(saved) ? saved : 'system';
    } catch (_) {
      return 'system';
    }
  }

  function applyTheme(pref) {
    const dark = pref === 'dark' || (pref === 'system' && darkQuery.matches);
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    const button = $('#theme-toggle');
    fill(button, icon(THEME_ICON[pref]));
    button.setAttribute('aria-label', `${t('header.theme')}: ${t(`theme.${pref}`)}`);
    button.title = t(`theme.${pref}`);
  }

  function initTheme() {
    applyTheme(themePref());
    $('#theme-toggle').addEventListener('click', () => {
      const next = THEME_CYCLE[(THEME_CYCLE.indexOf(themePref()) + 1) % THEME_CYCLE.length];
      try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* ignore */ }
      applyTheme(next);
    });
    darkQuery.addEventListener('change', () => { if (themePref() === 'system') applyTheme('system'); });
  }

  // ---------------------------------------------------------------------------
  // Browser notifications
  // ---------------------------------------------------------------------------
  const notifySupported = () => window.isSecureContext && 'Notification' in window && 'serviceWorker' in navigator;
  let swRegistration = null;

  function readJson(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch (_) { return fallback; }
  }

  function writeJson(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (_) { /* ignore */ }
  }

  function notifyPrefs() {
    const prefs = readJson(PREFS_KEY, null);
    const categories = Array.isArray(prefs?.categories) ? prefs.categories.filter((c) => NOTIFY_CATEGORIES.includes(c)) : [...NOTIFY_CATEGORIES];
    return { enabled: Boolean(prefs?.enabled), categories };
  }

  function notificationsActive() {
    return notifySupported() && notifyPrefs().enabled && Notification.permission === 'granted';
  }

  function renderNotifyButton() {
    const button = $('#notify-button');
    fill(button, icon('bell'));
    button.classList.toggle('btn--primary', notificationsActive());
    button.classList.toggle('btn--ghost', !notificationsActive());
  }

  async function showNotification(title, body, tag) {
    const options = { body, tag, icon: '/driveradar/static/brand/icon-192.png', badge: '/driveradar/static/brand/favicon-32.png', data: { url: '/driveradar/' } };
    try {
      if (swRegistration) await swRegistration.showNotification(title, options);
      else new Notification(title, options);
    } catch (_) { /* notification blocked */ }
  }

  function snapshotOf(data) {
    const drivers = {};
    ORDER.forEach((vendor) => {
      const card = data.drivers?.[vendor];
      if (card) drivers[vendor] = { version: card.version, verdict: card.decision.verdict };
    });
    return { drivers, alerts: (data.security_alerts || []).map((a) => a.id).filter(Boolean).slice(0, 60) };
  }

  async function detectChanges(data) {
    const previous = readJson(SEEN_KEY, null);
    const current = snapshotOf(data);
    writeJson(SEEN_KEY, current);
    if (!previous || !notificationsActive()) return;
    const { categories } = notifyPrefs();
    const severity = { install: 0, observe: 1, wait: 2, avoid: 3 };
    for (const vendor of ORDER) {
      const now = current.drivers[vendor];
      const before = previous.drivers?.[vendor];
      if (!now || !before || !categories.includes(vendor)) continue;
      const card = data.drivers[vendor];
      if (now.version !== before.version) {
        await showNotification(t('notif.newRelease', { vendor: VENDORS[vendor].name, version: now.version }), `${verdictLabel(card.decision)} — ${reasonText(card.decision)}`, `release-${vendor}`);
      } else if (severity[now.verdict] > severity[before.verdict] && severity[now.verdict] >= 2) {
        await showNotification(t('notif.escalation', { vendor: VENDORS[vendor].name, version: now.version }), t('notif.escalationBody', { verdict: verdictLabel(card.decision) }), `verdict-${vendor}`);
      }
    }
    if (categories.includes('vulnerabilities')) {
      const seen = new Set(previous.alerts || []);
      const fresh = (data.security_alerts || []).filter((a) => a.id && !seen.has(a.id) && ['critical', 'high'].includes(a.severity));
      for (const alert of fresh.slice(0, 3)) await showNotification(t('notif.alert'), alert.title, `alert-${alert.id}`);
    }
  }

  function renderNotifyForm() {
    const prefs = notifyPrefs();
    $('#notify-enabled').checked = prefs.enabled && (!notifySupported() || Notification.permission !== 'denied');
    fill($('#notify-categories'), ...NOTIFY_CATEGORIES.map((cat) =>
      h('label', { class: 'toggle-row' },
        h('span', null, h('strong', null, cat === 'vulnerabilities' ? t('notify.cat.vulnerabilities') : VENDORS[cat].name)),
        h('input', { class: 'switch', type: 'checkbox', name: 'notify-category', value: cat, checked: prefs.categories.includes(cat) }))));
    const error = $('#notify-error');
    error.hidden = true;
    if (!notifySupported()) { error.textContent = t('notify.unsupported'); error.hidden = false; }
    else if (Notification.permission === 'denied') { error.textContent = t('notify.denied'); error.hidden = false; }
  }

  async function saveNotifyForm(event) {
    event.preventDefault();
    const error = $('#notify-error');
    let enabled = $('#notify-enabled').checked;
    const categories = [...document.querySelectorAll('[name="notify-category"]:checked')].map((el) => el.value);
    if (enabled && !notifySupported()) {
      error.textContent = t('notify.unsupported'); error.hidden = false; return;
    }
    if (enabled && Notification.permission !== 'granted') {
      const permission = await Notification.requestPermission();
      if (permission !== 'granted') {
        enabled = false;
        error.textContent = t('notify.denied'); error.hidden = false;
      }
    }
    writeJson(PREFS_KEY, { enabled, categories });
    if (state.overview) writeJson(SEEN_KEY, snapshotOf(state.overview));
    renderNotifyButton();
    if (enabled) {
      $('#notify-dialog').close();
      await showNotification('DriveRadar', t('notify.enabledToast'), 'driveradar-enabled');
      toast(t('notify.saved'));
    } else if (error.hidden) {
      $('#notify-dialog').close();
      toast(t('notify.saved'));
    }
  }

  async function initNotifications() {
    if (notifySupported()) {
      try {
        swRegistration = await navigator.serviceWorker.register('/driveradar/service-worker.js', { scope: '/driveradar/' });
      } catch (_) { swRegistration = null; }
    }
    renderNotifyButton();
    $('#notify-button').addEventListener('click', () => { renderNotifyForm(); $('#notify-dialog').showModal(); });
    $('#notify-close').addEventListener('click', () => $('#notify-dialog').close());
    $('#notify-form').addEventListener('submit', saveNotifyForm);
  }

  // ---------------------------------------------------------------------------
  // Load / render cycle
  // ---------------------------------------------------------------------------
  function renderAll() {
    renderStatus();
    renderSummary();
    renderCards();
    renderAlerts();
    renderTrustRow();
    renderLegend();
    if (state.sources) renderSources();
  }

  function scheduleRefresh(delay) {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(loadOverview, delay);
  }

  async function loadOverview() {
    const errorBox = $('#error-box');
    try {
      const data = await getJson(`/overview?lang=${lang()}`);
      const changed = !state.overview || state.overview.last_updated !== data.last_updated;
      state.overview = data;
      state.lastLoadedAt = Date.now();
      state.retryDelay = 30000;
      if (changed) state.detailCache.clear();
      errorBox.hidden = true;
      renderAll();
      detectChanges(data);
      scheduleRefresh(REFRESH_MS);
    } catch (_) {
      renderStatus('error');
      if (!state.overview) {
        fill(errorBox, icon('alert'), h('span', null, t('status.error')));
        errorBox.hidden = false;
      }
      scheduleRefresh(state.retryDelay);
      state.retryDelay = Math.min(state.retryDelay * 2, REFRESH_MS);
    }
  }

  function initLanguage() {
    const select = $('#lang-select');
    select.value = I18N.getLang();
    select.addEventListener('change', async (event) => {
      I18N.setLang(event.target.value);
      I18N.applyStatic();
      applyTheme(themePref());
      state.detailCache.clear();
      renderLegend();
      renderSkeletons();
      await loadOverview();
      if (state.drawerVendor) openDrawer(state.drawerVendor);
    });
  }

  function initDrawer() {
    const drawer = $('#detail-drawer');
    fill($('#drawer-close'), icon('x'));
    fill($('#notify-close'), icon('x'));
    $('#drawer-close').addEventListener('click', closeDrawer);
    drawer.addEventListener('close', () => { state.drawerVendor = null; });
    drawer.addEventListener('click', (event) => { if (event.target === drawer) closeDrawer(); });
    $('#notify-dialog').addEventListener('click', (event) => { if (event.target === $('#notify-dialog')) $('#notify-dialog').close(); });
    document.querySelectorAll('#detail-drawer .tab').forEach((tab) => tab.addEventListener('click', () => selectTab(tab.dataset.tab)));
    $('#detail-drawer .tabs').addEventListener('keydown', (event) => {
      if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
      const tabs = [...document.querySelectorAll('#detail-drawer .tab')];
      const index = tabs.findIndex((tab) => tab.getAttribute('aria-selected') === 'true');
      const next = tabs[(index + (event.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
      selectTab(next.dataset.tab);
      next.focus();
    });
  }

  document.addEventListener('DOMContentLoaded', async () => {
    I18N.applyStatic();
    initTheme();
    initLanguage();
    initDrawer();
    renderLegend();
    renderSkeletons();
    $('#sources-disclosure').addEventListener('toggle', (event) => { if (event.target.open) loadSources(); });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && Date.now() - state.lastLoadedAt > REFRESH_MS) loadOverview();
    });
    initNotifications();
    await loadOverview();
    window.DriveRadarVotes?.refreshSession();
    const deepLink = location.hash.slice(1);
    if (VENDORS[deepLink] && state.overview?.drivers?.[deepLink]) openDrawer(deepLink);
  });
})();
