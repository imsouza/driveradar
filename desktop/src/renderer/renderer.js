const LABELS = {
  nvidia: 'NVIDIA GeForce',
  amd: 'AMD Radeon',
  intel: 'Intel Arc',
  windows: 'Windows 11'
};
const SHORT_LABELS = { nvidia: 'NVIDIA', amd: 'AMD', intel: 'Intel', windows: 'Windows' };
const I18N = window.DriveRadarDesktopI18n;

const $ = (sel) => document.querySelector(sel);

let currentData = null;
let currentSettings = null;
let currentAppInfo = null;
let localSystem = null;
let activeHistoryVendor = 'all';
let historySearch = '';
let activeAlertVendor = 'all';
let activeDashVendor = 'all';
let activeAboutSourceFilter = 'all';
let aboutSourceSearch = '';
let toastTimer = null;
let voteState = { token: '', issuedAt: 0, tallies: {}, myVotes: {}, pending: new Set() };
const DRIVER_DOWN_TAGS = [
  ['false_positive', 'vote.tag.false_positive'],
  ['works_fine', 'vote.tag.works_fine'],
  ['black_screen', 'vote.tag.black_screen'],
  ['crash_bsod', 'vote.tag.crash_bsod'],
  ['fps_drop', 'vote.tag.fps_drop'],
  ['install_fail', 'vote.tag.install_fail'],
  ['audio_display', 'vote.tag.audio_display']
];

async function refreshVoteSession() {
  try {
    const res = await window.driveRadar.getVoteSession();
    if (!res) return;
    voteState.token = res.vote_token || '';
    voteState.issuedAt = Date.now();
    voteState.tallies = { ...voteState.tallies, ...(res.tallies || {}) };
    voteState.myVotes = { ...voteState.myVotes, ...(res.my_votes || {}) };
    if (currentData) {
      renderDrivers(currentData);
      renderAlerts(currentData);
    }
  } catch (_) {}
}

async function submitDesktopVote(targetType, targetId, vote, reasonTag) {
  const key = `${targetType}:${targetId}`;
  if (voteState.pending.has(key)) return;
  voteState.pending.add(key);
  try {
    if (!voteState.token) await refreshVoteSession();
    const elapsed = Date.now() - voteState.issuedAt;
    if (elapsed < 1150) {
      await new Promise((resolve) => setTimeout(resolve, 1150 - elapsed));
    }
    let out = await window.driveRadar.castVote({
      vote_token: voteState.token,
      target_type: targetType,
      target_id: targetId,
      vote,
      reason_tag: reasonTag || null
    });
    if (out?.error === 403) {
      await refreshVoteSession();
      await new Promise((resolve) => setTimeout(resolve, 1150));
      out = await window.driveRadar.castVote({
        vote_token: voteState.token,
        target_type: targetType,
        target_id: targetId,
        vote,
        reason_tag: reasonTag || null
      });
    }
    if (out?.tally) voteState.tallies[key] = out.tally;
    if (out?.my_vote) voteState.myVotes[key] = out.my_vote;
    if (currentData) {
      renderDrivers(currentData);
      renderAlerts(currentData);
    }
  } finally {
    voteState.pending.delete(key);
  }
}

function buildDriverVoteBar(vendor, version, initialCommunity) {
  const targetId = `${vendor}:${version}`;
  const key = `driver:${targetId}`;
  const tally = voteState.tallies[key] || initialCommunity || { up: 0, down: 0, total: 0, quorum_met: false, signal: 'insufficient' };
  const myVote = voteState.myVotes[key] || null;
  const box = node('div', 'community-bar');
  const row = node('div', 'community-row');
  const info = node('div', 'community-info');
  const total = Number(tally.total || 0);
  const summaryText = total === 0
    ? tr('vote.shortIdle')
    : !tally.quorum_met
      ? tr('vote.formingSample', { count: total })
      : tr('vote.shortStats', { pct: tally.approval_pct ?? 0, count: total });
  info.append(node('small', 'community-eyebrow', tr('vote.driverTitle')));
  if (tally.signal === 'warning') {
    const issueLbl = tally.top_issue ? tr(`vote.tag.${tally.top_issue}`) : '';
    info.append(node('span', 'community-warn-pill', tr('vote.communityWarning', { issue: issueLbl })));
  } else {
    info.append(node('span', 'community-summary', summaryText));
  }
  const actions = node('div', 'vote-actions');
  const upBtn = node('button', `vote-btn up${myVote?.vote === 'up' ? ' active' : ''}`, `👍 ${tr('vote.stableBtn')} (${tally.up || 0})`);
  upBtn.type = 'button';
  const downBtn = node('button', `vote-btn down${myVote?.vote === 'down' ? ' active' : ''}`, `👎 ${tr('vote.issueBtn')} (${tally.down || 0})`);
  downBtn.type = 'button';
  actions.append(upBtn, downBtn);
  row.append(info, actions);
  box.append(row);

  const picker = node('div', 'vote-tags-picker');
  picker.hidden = true;
  picker.append(node('small', '', tr('vote.pickSymptom')));
  const pills = node('div', 'vote-tag-pills');
  DRIVER_DOWN_TAGS.forEach(([tagCode, lblKey]) => {
    const tBtn = node('button', `vote-tag-btn${myVote?.tag === tagCode ? ' active' : ''}`, tr(lblKey));
    tBtn.type = 'button';
    tBtn.addEventListener('click', () => {
      picker.hidden = true;
      submitDesktopVote('driver', targetId, 'down', tagCode);
    });
    pills.append(tBtn);
  });
  picker.append(pills);
  box.append(picker);

  upBtn.addEventListener('click', () => {
    picker.hidden = true;
    submitDesktopVote('driver', targetId, 'up', 'makes_sense');
  });
  downBtn.addEventListener('click', () => { picker.hidden = !picker.hidden; });
  return box;
}

function activeLang() {
  return I18N.resolveLang(currentSettings?.language || 'system', currentAppInfo?.systemLocale || navigator.language);
}

function tr(key, vars = null) {
  return I18N.t(activeLang(), key, vars);
}

function node(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function formatDate(value, includeTime = false) {
  if (!value) return tr('date.unknown');
  const d = /^\d{4}-\d{2}-\d{2}$/.test(String(value))
    ? new Date(`${value}T12:00:00Z`)
    : new Date(Number(value) < 10_000_000_000 ? Number(value) * 1000 : value);
  if (Number.isNaN(d.getTime())) return tr('date.unknown');
  return new Intl.DateTimeFormat(I18N.localeFor(activeLang()), includeTime
    ? { dateStyle: 'medium', timeStyle: 'short' }
    : { dateStyle: 'medium', timeZone: 'UTC' }).format(d);
}

function releaseAgeDays(value) {
  if (!value) return null;
  const d = /^\d{4}-\d{2}-\d{2}$/.test(String(value))
    ? new Date(`${value}T12:00:00Z`)
    : new Date(Number(value) < 10_000_000_000 ? Number(value) * 1000 : value);
  if (Number.isNaN(d.getTime())) return null;
  return Math.floor((Date.now() - d.getTime()) / 86_400_000);
}

function scoreTone(score) {
  if (score >= 72) return '';
  if (score >= 50) return 'medium';
  return 'low';
}

function localizeConfidence(label, score) {
  const low = String(label || '').toLowerCase();
  if (low === 'confirmada' || low === 'confirmed' || score >= 88) return tr('conf.confirmed');
  if (low === 'alta' || low === 'high' || score >= 72) return tr('conf.high');
  if (low === 'moderada' || low === 'moderate' || low === 'medium' || score >= 50) return tr('conf.medium');
  return tr('conf.low');
}

function localizeChannel(channel) {
  const raw = String(channel || '').trim();
  if (!raw) return '';
  const low = raw.toLowerCase();
  if (low.includes('preview opcional')) return tr('channel.previewD');
  if (low.includes('segurança (b)') || low.includes('seguranca (b)')) return tr('channel.securityB');
  if (low.includes('emergencial') || low.includes('out-of-band')) return tr('channel.outOfBand');
  return raw;
}

function resolveRisk(obj) {
  if (!obj || typeof obj !== 'object') {
    return { level: 'moderate', score: 38, critical_reasons: [], action: 'wait' };
  }
  const ra = obj.risk_assessment && typeof obj.risk_assessment === 'object' ? obj.risk_assessment : null;
  const rawAction = obj.recommendation?.action || obj.recommendation_action || 'wait';
  const rawLevel = String(ra?.level || obj.risk_level || '').toLowerCase();
  let score = ra?.score !== undefined && ra?.score !== null
    ? Number(ra.score)
    : obj.risk_score !== undefined && obj.risk_score !== null
      ? Number(obj.risk_score)
      : (rawLevel === 'critical' || rawAction === 'do_not_install' ? 90 : rawLevel === 'high' ? 65 : (rawAction === 'install' || rawAction === 'observe') ? 15 : 38);
  const criticalReasons = Array.isArray(ra?.critical_reasons) ? ra.critical_reasons : (Array.isArray(obj.critical_reasons) ? obj.critical_reasons : []);
  const isCritical = rawLevel === 'critical' || rawAction === 'do_not_install' || score >= 80;
  const level = isCritical ? 'critical' : ['high', 'moderate', 'low'].includes(rawLevel) ? rawLevel : (score >= 55 ? 'high' : score >= 25 ? 'moderate' : 'low');
  const action = isCritical ? 'do_not_install' : rawAction;
  return {
    level,
    score: Number.isFinite(score) ? Math.max(0, Math.min(100, Math.round(score))) : (isCritical ? 90 : 38),
    critical_reasons: criticalReasons,
    action
  };
}

function localizeAssessment(assessment, lang) {
  if (!assessment || typeof assessment !== 'object') return assessment;
  const tblock = lang && lang !== 'pt-BR' ? assessment.translations?.[lang] : null;
  if (!tblock || typeof tblock !== 'object') return assessment;
  const out = {
    ...assessment,
    headline: tblock.headline || assessment.headline,
    summary: tblock.summary || assessment.summary,
    recommendation: assessment.recommendation
      ? {
          ...assessment.recommendation,
          target_audience: tblock.target_audience || assessment.recommendation.target_audience,
          reason: tblock.reason || assessment.recommendation.reason
        }
      : undefined,
    risk_assessment: assessment.risk_assessment
      ? {
          ...assessment.risk_assessment,
          critical_reasons: Array.isArray(tblock.critical_reasons) && tblock.critical_reasons.length
            ? tblock.critical_reasons
            : assessment.risk_assessment.critical_reasons
        }
      : undefined
  };
  ['highlights', 'positive_signals', 'risk_signals', 'watch_items'].forEach((group) => {
    if (Array.isArray(out[group]) && Array.isArray(tblock[group])) {
      out[group] = out[group].map((item, idx) => (tblock[group][idx] ? { ...item, text: tblock[group][idx] } : item));
    }
  });
  return out;
}

function localizeBreakdownStep(step) {
  const code = step?.code;
  if (!code) return step?.label || '';
  if (code === 'independent_publishers') {
    const count = Number(step.count || 1);
    return tr(count === 1 ? 'breakdown.independent_publishers' : 'breakdown.independent_publishersPlural', { count });
  }
  if (code === 'version_conflicts') {
    const count = Number(step.count || 1);
    return tr(count === 1 ? 'breakdown.version_conflicts' : 'breakdown.version_conflictsPlural', { count });
  }
  return tr(`breakdown.${code}`);
}

function localizeAction(action) {
  const map = {
    install: tr('action.install'),
    observe: tr('action.observe'),
    wait: tr('action.wait'),
    do_not_install: tr('action.do_not_install')
  };
  return map[action] || tr('action.wait');
}

function localizeSummary(summary, lang) {
  if (!summary || typeof summary !== 'object') return summary;
  const tblock = lang && lang !== 'pt-BR' ? summary.translations?.[lang] : null;
  if (!tblock || typeof tblock !== 'object') return summary;
  return {
    ...summary,
    headline: tblock.headline || summary.headline,
    summary: tblock.summary || summary.summary,
    recommendation_reason: tblock.recommendation_reason || summary.recommendation_reason,
    critical_reasons: Array.isArray(tblock.critical_reasons) && tblock.critical_reasons.length ? tblock.critical_reasons : summary.critical_reasons,
    highlights: Array.isArray(tblock.highlights) && tblock.highlights.length ? tblock.highlights : summary.highlights,
    fixed_issues: Array.isArray(tblock.fixed_issues) && tblock.fixed_issues.length ? tblock.fixed_issues : summary.fixed_issues,
    known_issues: Array.isArray(tblock.known_issues) && tblock.known_issues.length ? tblock.known_issues : summary.known_issues,
    watch_items: Array.isArray(tblock.watch_items) && tblock.watch_items.length ? tblock.watch_items : summary.watch_items
  };
}

function applyStaticLabels() {
  document.documentElement.lang = activeLang();
  const navMap = { drivers: 'nav.drivers', dashboard: 'nav.dashboard', history: 'nav.history', alerts: 'nav.alerts', settings: 'nav.settings', about: 'nav.about' };
  document.querySelectorAll('.nav-item').forEach((btn) => {
    const lbl = btn.querySelector('.nav-label') || btn;
    if (navMap[btn.dataset.tab]) lbl.textContent = tr(navMap[btn.dataset.tab]);
  });
  const versTitle = $('#sidebar-vers-title');
  if (versTitle) versTitle.textContent = tr('sidebar.activeVersions');
  const rescanBtn = $('#btn-rescan-local');
  if (rescanBtn) rescanBtn.title = tr('local.rescanTitle');
  $('#btn-refresh').textContent = tr('btn.refresh');
  $('#banner-download').textContent = tr('banner.download');
  $('#banner-install').textContent = tr('banner.install');
  $('#download-reveal').textContent = tr('dl.showFolder');
  $('#download-cancel').textContent = tr('dl.cancel');
  $('#tab-drivers h1').textContent = tr('drivers.title');
  $('#drivers-subtitle').textContent = tr('drivers.subtitle');
  $('#drivers-tip-title').textContent = tr('drivers.waitTipTitle');
  $('#drivers-tip-body').textContent = tr('drivers.waitTipBody');
  $('#tab-dashboard h1').textContent = tr('dash.title');
  $('#dashboard-subtitle').textContent = tr('dash.subtitle');
  $('#tab-history h1').textContent = tr('history.title');
  $('#tab-history .panel-header p').textContent = tr('history.subtitle');
  $('#history-search').placeholder = tr('history.search');
  $('#tab-alerts h1').textContent = tr('alerts.title');
  $('#tab-alerts .panel-header p').textContent = tr('alerts.subtitle');
  $('#tab-settings h1').textContent = tr('settings.title');
  $('#tab-settings .panel-header p').textContent = tr('settings.subtitle');
  $('#tab-about h1').textContent = tr('about.title');
  $('#tab-about .panel-header p').textContent = tr('about.subtitle');
  $('#save-toast').textContent = tr('settings.saved');
}

function switchTab(tab) {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    const active = panel.id === `tab-${tab}`;
    panel.hidden = !active;
    panel.classList.toggle('active', active);
  });
}

function renderSyncMeta(data) {
  const dot = $('#sync-dot');
  const status = $('#sync-status');
  const timeEl = $('#sync-time');
  if (!data) {
    status.textContent = tr('sync.connecting');
    timeEl.textContent = tr('sync.waiting');
    return;
  }
  dot.classList.toggle('offline', Boolean(data._offline));
  status.textContent = data._offline
    ? tr('sync.offline')
    : data.status === 'partial'
      ? tr('sync.partial')
      : tr('sync.synced');
  timeEl.textContent = tr('sync.updatedAt', { date: formatDate(data.last_updated, true) });
}

function setNavBadge(id, value) {
  const badge = $(id);
  if (!badge) return;
  const num = Number(value || 0);
  badge.hidden = num <= 0;
  if (num > 0) badge.textContent = String(num);
}

function updateNavBadges(data) {
  if (!data) return;
  const enabledVendors = currentSettings?.vendors || { nvidia: true, amd: true, intel: true, windows: true };
  const driverCount = Object.keys(LABELS).filter((v) => enabledVendors[v]).length || 4;
  const histCount = Object.values(data.history || {}).reduce((s, arr) => s + (arr?.length || 0), 0);
  const alertCount = (data.security_alerts || []).length;
  const sourceCount = data.source_audit?.configured_sources || (data.source_audit?.sources || []).length || 0;
  setNavBadge('#badge-drivers', driverCount);
  setNavBadge('#badge-history', histCount);
  setNavBadge('#badge-alerts', alertCount);
  setNavBadge('#badge-about', sourceCount);
}

function renderKpiStrip(data) {
  const strip = $('#drivers-kpi-strip');
  if (!strip) return;
  strip.replaceChildren();
  if (!data) return;
  const collection = data.collection || data.source_audit || {};
  const drivers = Object.values(data.drivers || {});
  const verifiedCount = drivers.filter((d) => d?.verification?.primary_confirmed).length;
  const avgScore = drivers.length
    ? Math.round(drivers.reduce((s, d) => s + Number(d?.verification?.score || 0), 0) / drivers.length)
    : 0;
  const conflicts = drivers.reduce((s, d) => s + (d?.verification?.conflicts?.length || 0), 0);
  const alertsCount = (data.security_alerts || []).length;

  const cards = [
    {
      eyebrow: tr('kpi.reachable'),
      val: `${collection.reachable_sources || 0}/${collection.configured_sources || 0}`,
      sub: tr('kpi.publishers', { count: collection.independent_publishers || 0 }),
      onClick: () => {
        switchTab('about');
        setTimeout(() => $('#about-sources-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 40);
      }
    },
    {
      eyebrow: tr('kpi.verified'),
      val: `${verifiedCount}/${drivers.length || 4}`,
      sub: tr('kpi.verifiedSub'),
      onClick: null
    },
    {
      eyebrow: tr('kpi.confidence'),
      val: `${avgScore}%`,
      sub: tr('kpi.confidenceSub'),
      onClick: null
    },
    {
      eyebrow: tr('kpi.alerts'),
      val: String(conflicts + alertsCount),
      sub: tr('kpi.alertsSub', { count: alertsCount }),
      onClick: () => switchTab('alerts')
    }
  ];

  cards.forEach((c) => {
    const el = node(c.onClick ? 'button' : 'div', 'kpi-card');
    if (c.onClick) {
      el.type = 'button';
      el.addEventListener('click', c.onClick);
    }
    el.append(node('small', '', c.eyebrow), node('strong', '', c.val), node('span', '', c.sub));
    strip.append(el);
  });
}

function openCurrentDriverDetails(vendor) {
  const item = currentData?.drivers?.[vendor];
  if (!item?.version) return;
  const ver = item.verification || {};
  const hist = (currentData?.history?.[vendor] || []).find((h) => h.version === item.version) || {
    version: item.version,
    date: item.release_date,
    channel: item.channel,
    os_build: item.os_build,
    file_size: item.file_size,
    sha256: item.sha256,
    source_name: item.source_name,
    official_url: item.official_url,
    release_notes_url: item.release_notes_url,
    primary_verified: ver.primary_confirmed,
    verification: ver,
    verdict_history: item.verdict_history
  };
  openHistoryDialog(vendor, hist, 0);
}

function parseVerNums(vendor, raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (vendor === 'intel') {
    const norm = s.split('.').length === 2 ? `32.0.${s}` : s;
    const m = norm.match(/\d+/g);
    return m ? m.map(Number) : null;
  }
  if (vendor === 'windows') {
    const b = s.replace(/^Build\s+/i, '').match(/\d+/g);
    return b ? b.map(Number) : null;
  }
  const m = s.match(/\d+/g);
  return m ? m.map(Number) : null;
}

function cmpVersion(vendor, aVer, bVer) {
  const a = parseVerNums(vendor, aVer);
  const b = parseVerNums(vendor, bVer);
  if (!a || !b) return null;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if ((a[i] || 0) > (b[i] || 0)) return 1;
    if ((a[i] || 0) < (b[i] || 0)) return -1;
  }
  return 0;
}

function evaluateInstalledVendor(vendor, data) {
  const hw = localSystem?.vendors?.[vendor];
  if (!localSystem) {
    return { detected: false, scanning: true, sidebarLabel: SHORT_LABELS[vendor], displayVer: '…', cardVer: '…', tone: 'none', statusText: tr('local.scanning'), histMatch: null };
  }
  if (!hw?.detected) {
    return { detected: false, scanning: false, sidebarLabel: SHORT_LABELS[vendor], displayVer: '—', cardVer: '—', tone: 'none', statusText: tr('local.notDetected'), histMatch: null };
  }

  const drv = data?.drivers?.[vendor] || {};
  const assess = data?.advisor?.assessments?.[vendor];
  const histList = data?.history?.[vendor] || [];
  const latestRisk = resolveRisk(assess);
  const maturity = assess?.maturity || drv.maturity || {};
  const latestIsCrit = assess?.status === 'ready' && (latestRisk.level === 'critical' || latestRisk.action === 'do_not_install');
  const latestAction = latestIsCrit ? 'do_not_install' : (assess?.recommendation?.action || (maturity.in_quarantine ? 'observe' : 'wait'));
  const latestCompact = vendor === 'intel' ? String(drv.version || '').replace(/^32\.0\./, '') : String(drv.version || '');

  let sidebarLabel = SHORT_LABELS[vendor];
  let installedVer = hw.version || '';
  let compactInstalled = vendor === 'intel' ? installedVer.replace(/^32\.0\./, '') : installedVer;
  let cardVer = compactInstalled;
  let histMatch = null;
  let cmp = null;

  if (vendor === 'windows') {
    sidebarLabel = SHORT_LABELS.windows;
    const editionShort = hw.editionShort || 'Windows';
    const dispVer = hw.displayVersion || '';
    const buildMap = drv.build_kb_map || {};
    const branchLatestMap = drv.branch_latest || {};
    const hotfixes = hw.hotfixes || [];
    const allKnown = [
      ...(drv.version ? [{ version: drv.version, os_build: drv.os_build, isCurrent: true }] : []),
      ...histList
    ];

    const catalogKb = (hw.osBuild && buildMap[hw.osBuild]) ? String(buildMap[hw.osBuild]).toUpperCase() : null;
    const exactBuildEntry = allKnown.find((entry) => entry.os_build && hw.osBuild && entry.os_build === hw.osBuild);
    const ubrPart = hw.osBuild && hw.osBuild.includes('.') ? hw.osBuild.split('.')[1] : '';
    const sameWaveEntry = (!catalogKb && !exactBuildEntry && ubrPart && hw.buildMajor >= 26100)
      ? allKnown.find((entry) => entry.os_build && String(entry.os_build).endsWith(`.${ubrPart}`))
      : null;
    const hotfixMatchedEntry = allKnown.find((entry) => entry.version && hotfixes.includes(String(entry.version).toUpperCase()));

    const resolvedKb = catalogKb
      || exactBuildEntry?.version
      || hw.activeKb
      || sameWaveEntry?.version
      || hotfixMatchedEntry?.version
      || hotfixes[0]
      || null;

    if (resolvedKb) {
      installedVer = resolvedKb;
      compactInstalled = resolvedKb;
      cardVer = resolvedKb;
      histMatch = histList.find((h) => String(h.version || '').toUpperCase() === resolvedKb.toUpperCase()) || null;
    } else if (hw.osBuild) {
      installedVer = `Build ${hw.osBuild}`;
      compactInstalled = hw.osBuild;
      cardVer = hw.osBuild;
    } else {
      compactInstalled = dispVer || editionShort;
      cardVer = compactInstalled;
    }

    const branchKey = hw.buildMajor ? String(hw.buildMajor) : '';
    const branchLatest = branchKey ? branchLatestMap[branchKey] : null;
    const headlineBranch = String(drv.os_build || '').split('.')[0];

    if (branchLatest && branchKey && branchKey !== headlineBranch && String(branchLatest.kb || '').toUpperCase() !== String(drv.version || '').toUpperCase()) {
      const branchCmp = (hw.osBuild && branchLatest.os_build)
        ? cmpVersion('windows', hw.osBuild, branchLatest.os_build)
        : (resolvedKb && branchLatest.kb && resolvedKb.toUpperCase() === String(branchLatest.kb).toUpperCase() ? 0 : -1);
      const branchHist = histList.find((h) => h.version === branchLatest.kb) || null;
      const branchRisk = branchHist?.release_summary ? resolveRisk(branchHist.release_summary) : null;
      const branchCrit = branchRisk && (branchRisk.level === 'critical' || branchRisk.action === 'do_not_install');
      const instHistRisk = histMatch?.release_summary ? resolveRisk(histMatch.release_summary) : null;
      const instCrit = instHistRisk && (instHistRisk.level === 'critical' || instHistRisk.action === 'do_not_install');
      const winMeta = `${hw.productName || editionShort}${dispVer ? ` ${dispVer}` : ''}${hw.osBuild ? ` · Build ${hw.osBuild}` : ''}`;
      const winBase = {
        detected: true,
        sidebarLabel,
        displayVer: compactInstalled,
        cardVer,
        fullVer: `${winMeta} · ${installedVer}`,
        deviceName: hw.productName || editionShort,
        histMatch
      };
      if (instCrit) return { ...winBase, tone: 'critical', statusText: tr('local.critInstalled') };
      if (branchCmp !== null && branchCmp >= 0) return { ...winBase, tone: 'install', statusText: tr('local.upToDateSafe') };
      if (branchCrit) return { ...winBase, tone: 'observe', statusText: tr('local.keepCurrentCrit') };
      return { ...winBase, tone: 'install', statusText: tr('local.updateSafe', { ver: branchLatest.kb }) };
    }

    if (hw.buildMajor > 0 && hw.buildMajor < 22000 && !branchLatest) {
      return {
        detected: true,
        sidebarLabel,
        displayVer: compactInstalled,
        cardVer,
        fullVer: `${hw.productName || editionShort}${dispVer ? ` ${dispVer}` : ''}${hw.osBuild ? ` · Build ${hw.osBuild}` : ''} · ${installedVer}`,
        deviceName: hw.productName || editionShort,
        tone: 'install',
        statusText: tr('local.win10Active'),
        histMatch
      };
    }

    const targetWinBuild = (branchLatest && branchLatest.os_build) ? branchLatest.os_build : drv.os_build;
    if (drv.version && installedVer.toUpperCase() === String(drv.version).toUpperCase()) {
      cmp = 0;
    } else if (hw.osBuild && targetWinBuild) {
      cmp = cmpVersion('windows', hw.osBuild, targetWinBuild);
    } else if (/^KB/i.test(installedVer) && /^KB/i.test(drv.version || '')) {
      cmp = cmpVersion('windows', installedVer, drv.version);
    }
  } else {
    histMatch = histList.find((h) => cmpVersion(vendor, installedVer, h.version) === 0) || null;
    if (drv.version) {
      cmp = cmpVersion(vendor, installedVer, drv.version);
    }
  }

  // Check if the user's OWN installed version is marked Critical!
  const installedHistRisk = histMatch?.release_summary ? resolveRisk(histMatch.release_summary) : null;
  const installedIsCrit = (cmp === 0 && latestIsCrit)
    || (installedHistRisk && (installedHistRisk.level === 'critical' || installedHistRisk.action === 'do_not_install'));

  const baseInfo = {
    detected: true,
    sidebarLabel,
    displayVer: compactInstalled,
    cardVer,
    fullVer: vendor === 'windows' && hw.osBuild ? `${sidebarLabel} · Build ${hw.osBuild}${/^KB/i.test(installedVer) ? ` (${installedVer})` : ''}` : installedVer,
    deviceName: hw.name || hw.productName || LABELS[vendor],
    histMatch
  };

  if (installedIsCrit) {
    return { ...baseInfo, tone: 'critical', statusText: tr('local.critInstalled') };
  }

  if (cmp === 0) {
    if (latestAction === 'observe') {
      return { ...baseInfo, tone: 'observe', statusText: tr('local.upToDateObserve') };
    }
    if (latestAction === 'wait') {
      return { ...baseInfo, tone: 'wait', statusText: tr('local.upToDateWait') };
    }
    return { ...baseInfo, tone: 'install', statusText: tr('local.upToDateSafe') };
  }

  if (cmp !== null && cmp > 0) {
    return { ...baseInfo, tone: 'observe', statusText: tr('local.newerInstalled') };
  }

  // Installed version is older than latest (or unknown delta with newer release available)
  if (latestIsCrit) {
    return { ...baseInfo, tone: 'observe', statusText: tr('local.keepCurrentCrit') };
  }
  if (latestAction === 'observe') {
    return { ...baseInfo, tone: 'observe', statusText: tr('local.updateObserve', { ver: latestCompact }) };
  }
  if (latestAction === 'wait') {
    return { ...baseInfo, tone: 'wait', statusText: tr('local.updateHold', { ver: latestCompact }) };
  }
  return {
    ...baseInfo,
    tone: 'install',
    statusText: latestCompact ? tr('local.updateSafe', { ver: latestCompact }) : tr('local.upToDateSafe')
  };
}

function renderSidebarVersions(data) {
  const box = $('#sidebar-versions-box');
  const list = $('#sidebar-versions');
  if (!box || !list) return;
  list.replaceChildren();
  const enabledVendors = currentSettings?.vendors || { nvidia: true, amd: true, intel: true, windows: true };
  const selected = Object.keys(LABELS).filter((v) => enabledVendors[v]);
  if (!selected.length) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  selected.forEach((vendor) => {
    const info = evaluateInstalledVendor(vendor, data);
    const btn = node('button', `sidebar-ver-item${info.tone === 'critical' ? ' crit-border' : ''}`);
    btn.type = 'button';
    const hwPart = info.deviceName ? `${info.deviceName} · ` : '';
    btn.title = `${hwPart}${info.fullVer || info.displayVer} — ${info.statusText}`;

    const top = node('div', 'sidebar-ver-top');
    const left = node('span', 'sidebar-ver-left');
    left.append(node('span', `ver-dot ${info.tone}`), node('span', '', info.sidebarLabel || SHORT_LABELS[vendor]));
    top.append(left, node('span', 'ver-code', info.displayVer));
    btn.append(top, node('span', `sidebar-ver-status ${info.tone}`, info.statusText));

    btn.addEventListener('click', () => {
      if (info.histMatch) {
        openHistoryDialog(vendor, info.histMatch, 0);
      } else if (data?.drivers?.[vendor]?.version) {
        openCurrentDriverDetails(vendor);
      } else {
        switchTab('drivers');
      }
    });
    list.append(btn);
  });
}

const VERDICT_TONE = { install: 'safe', observe: 'soak', wait: 'caution', avoid: 'danger' };
const VERDICT_GLYPH = { install: 'M5 12.5l4.5 4.5L19 7.5', observe: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 1 0 0-6z', wait: 'M9 6.5v11M15 6.5v11', avoid: 'M7 7l10 10M17 7L7 17' };
const ACTION_TO_VERDICT = { install: 'install', observe: 'observe', wait: 'wait', do_not_install: 'avoid' };

function verdictIconNode(verdict) {
  const ns = 'http://www.w3.org/2000/svg';
  const wrap = node('span', `vicon tone-${VERDICT_TONE[verdict] || 'caution'}`);
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.6');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', VERDICT_GLYPH[verdict] || VERDICT_GLYPH.wait);
  svg.append(path);
  wrap.append(svg);
  return wrap;
}

/** Server-side decision (DriveRadar API >= 4.0) with a conservative fallback for older servers. */
// The server decides the verdict from the canonical (pt-BR) snapshot, so its
// reason/headline/key_points are pt-BR. Re-derive those texts from the
// assessment already localized for the UI language, mirroring
// ReleaseDecisionPolicy (radar_core/domain/decision.py).
const MAX_KEY_POINTS = 3;
function cleanTexts(values, limit = MAX_KEY_POINTS) {
  const out = [];
  if (!Array.isArray(values)) return out;
  for (const value of values) {
    const raw = value && typeof value === 'object' ? value.text : value;
    const text = String(raw || '').split(/\s+/).filter(Boolean).join(' ');
    if (text && !out.includes(text)) out.push(text.slice(0, 240));
    if (out.length >= limit) break;
  }
  return out;
}

function localizeDecisionText(decision, assess) {
  // Empty reason/headline means the advisor text was not grounded: nothing to translate.
  if (!assess || (!decision.reason && !decision.headline)) return decision;
  const reason = cleanTexts([assess.recommendation?.reason], 1)[0] || decision.reason;
  const headline = cleanTexts([assess.headline], 1)[0] || decision.headline;
  let points;
  if (decision.verdict === 'avoid' || decision.verdict === 'wait') {
    points = cleanTexts(assess.risk_assessment?.critical_reasons);
    if (!points.length) points = cleanTexts(assess.risk_signals);
  } else {
    points = cleanTexts(assess.positive_signals);
    if (!points.length) points = cleanTexts(assess.highlights);
    if (decision.caveat) points = [...points.slice(0, MAX_KEY_POINTS - 1), ...cleanTexts(assess.risk_signals, 1)];
  }
  return {
    ...decision,
    reason: reason.slice(0, 360),
    headline: headline.slice(0, 200),
    key_points: points.length ? points.slice(0, MAX_KEY_POINTS) : (decision.key_points || [])
  };
}

function resolveDecision(item, assess) {
  if (item?.decision?.verdict) return localizeDecisionText(item.decision, assess);
  const riskInfo = resolveRisk(assess);
  const maturity = assess?.maturity || item?.maturity || {};
  let verdict = ACTION_TO_VERDICT[riskInfo.action] || 'wait';
  if (assess?.status !== 'ready') verdict = maturity.in_quarantine ? 'observe' : 'wait';
  return {
    verdict,
    tone: VERDICT_TONE[verdict],
    risk_level: riskInfo.level,
    risk_score: riskInfo.score,
    confidence: Number(item?.verification?.score || 0) >= 72 ? 'high' : 'medium',
    reason_code: verdict === 'observe' ? 'soaking' : 'insufficient_evidence',
    reason: assess?.recommendation?.reason || '',
    key_points: [],
    caveat: verdict === 'install' && ['moderate', 'high'].includes(riskInfo.level),
    data_fresh: item?.source_status !== 'stale',
    soak: maturity.in_quarantine ? { day: maturity.soak_day || 1, total_days: maturity.window_days || 4, remaining_hours: maturity.remaining_hours || 0, progress_pct: maturity.progress_pct || 0 } : null,
    escalation: null
  };
}

function decisionLabel(decision) {
  if (decision.verdict === 'install' && decision.caveat) return tr('ui.verdict.installCaveat');
  return tr(`ui.verdict.${decision.verdict}`);
}

function renderDrivers(data) {
  renderKpiStrip(data);
  const grid = $('#driver-grid');
  grid.replaceChildren();
  const drivers = data?.drivers || {};
  const assessments = data?.advisor?.assessments || {};
  const enabledVendors = currentSettings?.vendors || { nvidia: true, amd: true, intel: true, windows: true };
  const visibleVendors = Object.keys(LABELS).filter((v) => enabledVendors[v]);
  const listToRender = visibleVendors.length ? visibleVendors : Object.keys(LABELS);

  const lang = activeLang();
  listToRender.forEach((vendor) => {
    const item = drivers[vendor] || {};
    const ver = item.verification || {};
    const assess = localizeAssessment(assessments[vendor], lang);
    const decision = resolveDecision(item, assess);
    const tone = VERDICT_TONE[decision.verdict] || 'caution';
    const card = node('article', `card vcard tone-${tone}${decision.verdict === 'avoid' ? ' risk-critical' : ''}`);

    const head = node('div', 'card-head');
    const headLeft = node('div', 'card-head-left');
    headLeft.append(node('h2', '', LABELS[vendor]));
    const localInfo = evaluateInstalledVendor(vendor, data);
    if (localInfo.detected) {
      const localPill = node('span', `local-pc-pill ${localInfo.tone}`, tr('local.installedPill', { ver: localInfo.cardVer || localInfo.displayVer }));
      localPill.title = `${localInfo.deviceName || LABELS[vendor]} · ${localInfo.statusText}`;
      headLeft.append(localPill);
    }
    head.append(headLeft);
    if (!decision.data_fresh) {
      const stale = node('span', 'stale-pill', tr('ui.card.stale'));
      stale.title = tr('ui.card.staleTitle');
      head.append(stale);
    }
    card.append(head);

    const verRow = node('div', 'ver-row');
    verRow.append(node('strong', '', item.version || tr('drivers.unavailable')));
    const metaParts = [formatDate(item.release_date)];
    if (item.channel) metaParts.push(localizeChannel(item.channel));
    if (item.os_build) metaParts.push(`Build ${item.os_build}`);
    if (item.file_size) metaParts.push(item.file_size);
    const metaSmall = node('small', '', metaParts.join(' · '));
    metaSmall.title = metaParts.join(' · ');
    verRow.append(metaSmall);
    card.append(verRow);

    const vBox = node('div', `verdict-box clickable verdict-${decision.verdict} tone-${tone}`);
    if (item.version) vBox.addEventListener('click', () => openCurrentDriverDetails(vendor));
    vBox.append(verdictIconNode(decision.verdict));
    const vBody = node('div', 'verdict-body');
    vBody.append(node('strong', 'verdict-label', decisionLabel(decision)));
    const reasonText = decision.reason || tr(`ui.reason.${decision.reason_code || 'insufficient_evidence'}`);
    const copyP = node('p', 'verdict-copy', reasonText);
    copyP.title = reasonText;
    vBody.append(copyP);
    vBox.append(vBody);
    card.append(vBox);

    if (decision.escalation) {
      card.append(node('div', 'verdict-change-banner escalated', tr('ui.card.escalated', {
        from: tr(`ui.verdict.${decision.escalation.from_verdict}`),
        to: tr(`ui.verdict.${decision.escalation.to_verdict}`),
        ago: formatDate(decision.escalation.changed_at)
      })));
    }

    if (decision.soak) {
      const soakWrap = node('div', 'soak-inline');
      const remaining = Math.ceil(Number(decision.soak.remaining_hours || 0));
      soakWrap.append(node('small', '', `${tr('ui.card.soakDay', { day: decision.soak.day, total: decision.soak.total_days })}${remaining > 0 ? ` · ${tr('ui.card.soakRemaining', { hours: remaining })}` : ''}`));
      const bar = node('progress', 'meter-progress soak');
      bar.max = 100;
      bar.value = Math.max(2, Number(decision.soak.progress_pct || 0));
      soakWrap.append(bar);
      card.append(soakWrap);
    }

    const points = (decision.key_points || []).slice(0, 2);
    if (points.length) {
      const list = node('ul', 'key-points');
      points.forEach((text) => list.append(node('li', '', text)));
      card.append(list);
    }

    if (item.version) card.append(buildDriverVoteBar(vendor, item.version, item.community));

    const foot = node('div', 'card-foot');
    const count = Number(ver.independent_publishers || 0);
    const conf = tr(`ui.trust.${['high', 'medium', 'low'].includes(decision.confidence) ? decision.confidence : 'low'}`);
    let trustText = count === 1 ? tr('ui.trust.lineOne', { conf }) : tr('ui.trust.line', { conf, count });
    if (!decision.data_fresh) trustText = tr('ui.trust.stale');
    else if (!count) trustText = tr('ui.trust.none');
    foot.append(node('small', 'trust-line', trustText));
    const links = node('div', 'link-row');
    if (item.version) {
      const btn = node('button', 'btn-outline', tr('drivers.details'));
      btn.type = 'button';
      btn.addEventListener('click', () => openCurrentDriverDetails(vendor));
      links.append(btn);
    }
    const downloadUrl = item.download_link || item.official_url;
    if (downloadUrl && ['install', 'observe'].includes(decision.verdict)) {
      const dl = node('button', 'btn-download', vendor === 'windows' ? tr('drivers.officialPage') : tr('drivers.download').replace(/\s*↗$/, ''));
      dl.type = 'button';
      dl.addEventListener('click', () => window.driveRadar.downloadDriver(downloadUrl));
      links.append(dl);
    }
    foot.append(links);
    card.append(foot);
    grid.append(card);
  });
}

function renderHistory(data) {
  const history = data?.history || {};
  const filters = $('#history-filters');
  filters.replaceChildren();
  [['all', tr('history.all')], ...Object.keys(LABELS).map((v) => [v, SHORT_LABELS[v]])].forEach(([key, label]) => {
    const count = key === 'all'
      ? Object.values(history).reduce((s, arr) => s + (arr?.length || 0), 0)
      : (history[key] || []).length;
    const btn = node('button', `filter-pill ${activeHistoryVendor === key ? 'active' : ''}`, `${label} (${count})`);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      activeHistoryVendor = key;
      renderHistory(currentData);
    });
    filters.append(btn);
  });

  const grid = $('#history-grid');
  grid.replaceChildren();
  const lang = activeLang();
  const q = historySearch.trim().toLowerCase();
  const vendors = activeHistoryVendor === 'all' ? Object.keys(LABELS) : [activeHistoryVendor];
  vendors.forEach((vendor) => {
    const card = node('article', 'history-card');
    const items = (history[vendor] || []).filter((item) => {
      if (!q) return true;
      const rs = localizeSummary(item.release_summary, lang) || {};
      const hay = [item.version, item.channel, localizeChannel(item.channel), item.os_build, item.date, rs.headline, rs.summary, ...(rs.highlights || []), ...(rs.fixed_issues || []), ...(rs.known_issues || [])].filter(Boolean).join(' ').toLowerCase();
      return hay.includes(q);
    });
    const head = node('div', 'history-card-head');
    head.append(node('h2', '', LABELS[vendor]));
    head.append(node('small', '', tr(items.length === 1 ? 'history.records' : 'history.recordsPlural', { count: items.length })));
    card.append(head);

    const ol = node('ol');
    if (!items.length) ol.append(node('li', '', q ? tr('history.emptyFilter') : tr('history.empty')));
    const curVer = data?.drivers?.[vendor]?.version;
    items.forEach((item, idx) => {
      const li = node('li');
      const btn = node('button', 'history-row');
      btn.type = 'button';
      const left = node('div');
      left.append(node('strong', '', item.version));
      const metaParts = [formatDate(item.date)];
      if (item.channel) metaParts.push(localizeChannel(item.channel));
      if (item.verification?.score !== undefined) metaParts.push(`${item.verification.score}%`);
      left.append(node('small', '', metaParts.join(' · ')));
      const localSummary = localizeSummary(item.release_summary, lang);
      if (localSummary?.headline) left.append(node('div', 'snippet', localSummary.headline));
      const rightCol = node('div', 'history-row-meta');
      const isCur = item.version === curVer;
      rightCol.append(node('span', isCur ? 'tag-current' : 'tag-detail', isCur ? tr('history.current') : tr('history.details')));
      if (localSummary) {
        const rsRisk = resolveRisk(localSummary);
        if (rsRisk.level === 'critical' || rsRisk.action === 'do_not_install') {
          rightCol.append(node('span', 'tag-critical', tr('action.criticalBadge')));
        }
      }
      btn.append(left, rightCol);
      btn.addEventListener('click', () => openHistoryDialog(vendor, item, idx));
      li.append(btn);
      ol.append(li);
    });
    card.append(ol);
    grid.append(card);
  });
}

function populateDialog(vendor, item, isLoading) {
  const body = $('#dialog-body');
  const lang = activeLang();
  $('#dialog-eyebrow').textContent = `${LABELS[vendor]} · ${tr('dialog.eyebrow')}`;
  $('#dialog-title').textContent = `${LABELS[vendor]} ${item.version || ''}`.trim();
  body.replaceChildren();

  if (isLoading) {
    body.append(node('p', '', tr('dialog.loading')));
  }

  const rs = localizeSummary(item.release_summary, lang);
  if (rs) {
    const riskInfo = resolveRisk(rs);
    const isCritical = riskInfo.level === 'critical' || riskInfo.action === 'do_not_install';
    const act = isCritical ? 'do_not_install' : (rs.recommendation_action || 'wait');
    const vBox = node('div', isCritical ? 'verdict-box critical do_not_install' : `verdict-box ${act}${riskInfo.level === 'high' ? ' high' : ''}`);
    const vTop = node('div', 'verdict-top');
    vTop.append(node('small', '', tr('drivers.rec')));
    const badges = node('div', 'verdict-badges');
    if (isCritical) badges.append(node('span', 'critical-badge', tr('action.criticalBadge')));
    if (rs.risk_level) {
      badges.append(node('span', `risk-pill risk-${riskInfo.level}`, tr('risk.scoreLabel', { level: tr(`risk.${riskInfo.level}`), score: riskInfo.score })));
    }
    vTop.append(badges);
    vBox.append(vTop);
    vBox.append(node('strong', '', localizeAction(act)));
    vBox.append(node('p', '', rs.recommendation_reason || ''));
    if (isCritical && riskInfo.critical_reasons.length) {
      const crUl = node('ul', 'critical-reasons-list');
      riskInfo.critical_reasons.forEach((reason) => crUl.append(node('li', '', reason)));
      vBox.append(crUl);
    }
    body.append(vBox);
    if (rs.headline) body.append(node('strong', '', rs.headline));
    if (rs.summary) body.append(node('p', '', rs.summary));

    [
      [tr('dialog.highlights'), rs.highlights || []],
      [tr('dialog.fixed'), rs.fixed_issues || []],
      [tr('dialog.known'), rs.known_issues || []],
      [tr('dialog.watch'), rs.watch_items || []]
    ].forEach(([title, list]) => {
      if (!list.length) return;
      const sec = node('div', 'dialog-section');
      sec.append(node('h3', '', title));
      const ul = node('ul');
      list.forEach((line) => ul.append(node('li', '', line)));
      sec.append(ul);
      body.append(sec);
    });
  }

  const isLiveCurrent = item.version && item.version === currentData?.drivers?.[vendor]?.version;
  const liveAssess = isLiveCurrent ? localizeAssessment(currentData?.advisor?.assessments?.[vendor], lang) : null;
  if (liveAssess && !rs) {
    const lRisk = resolveRisk(liveAssess);
    const lCrit = lRisk.level === 'critical' || lRisk.action === 'do_not_install';
    const lAct = lCrit ? 'do_not_install' : (liveAssess.recommendation?.action || 'wait');
    const lBox = node('div', lCrit ? 'verdict-box critical do_not_install' : `verdict-box ${lAct}${lRisk.level === 'high' ? ' high' : ''}`);
    lBox.append(node('strong', '', localizeAction(lAct)), node('p', '', liveAssess.recommendation?.reason || liveAssess.summary || ''));
    if (lCrit && lRisk.critical_reasons.length) {
      const crUl = node('ul', 'critical-reasons-list');
      lRisk.critical_reasons.forEach((r) => crUl.append(node('li', '', r)));
      lBox.append(crUl);
    }
    body.append(lBox);
  }
  if (liveAssess) {
    const signalGroups = [
      [tr('drivers.highlights'), liveAssess.highlights || [], 'highlights'],
      [tr('drivers.positives'), liveAssess.positive_signals || [], 'positives'],
      [tr('drivers.risks'), liveAssess.risk_signals || [], 'risks'],
      [tr('drivers.watch'), liveAssess.watch_items || [], 'watch']
    ].filter(([, arr]) => arr.some((entry) => entry?.text));
    if (signalGroups.length) {
      const sGrid = node('div', 'signal-mini-grid');
      signalGroups.forEach(([title, arr, cls]) => {
        const box = node('div', `signal-mini-box ${cls}`);
        box.append(node('small', '', title));
        const ul = node('ul');
        arr.forEach((entry) => {
          if (entry?.text) ul.append(node('li', '', entry.text));
        });
        box.append(ul);
        sGrid.append(box);
      });
      body.append(sGrid);
    }
  }

  const verSnap = item.verification || (item.version === currentData?.drivers?.[vendor]?.version ? currentData?.drivers?.[vendor]?.verification : null);
  if (verSnap && ((verSnap.breakdown || []).length || (verSnap.agreements || []).length)) {
    const crossSec = node('div', 'dialog-section');
    crossSec.append(node('h3', '', tr('dialog.crossover')));
    if ((verSnap.breakdown || []).length) {
      const bList = node('ul', 'breakdown-list');
      verSnap.breakdown.forEach((step) => {
        const li = node('li');
        li.append(node('span', '', localizeBreakdownStep(step)));
        const sign = step.delta > 0 ? `+${step.delta}` : String(step.delta);
        li.append(node('span', `breakdown-delta ${step.kind || 'neutral'}`, `${sign} pts`));
        bList.append(li);
      });
      crossSec.append(bList);
    }
    if ((verSnap.agreements || []).length) {
      const chips = node('div', 'chips');
      verSnap.agreements.forEach((ag) => {
        const label = ag.publisher || ag.source_name || 'Source';
        const btn = node('button', `chip-btn ${ag.tier === 'primary' ? 'primary' : ''}`, `${label} ↗`);
        btn.type = 'button';
        btn.title = ag.title || label;
        btn.addEventListener('click', () => window.driveRadar.openExternal(ag.url));
        chips.append(btn);
      });
      crossSec.append(chips);
    }
    body.append(crossSec);
  }

  const statProof = item.release_summary?.statistical_crossover
    || (isLiveCurrent ? (currentData?.drivers?.[vendor]?.statistical_crossover || currentData?.advisor?.assessments?.[vendor]?.statistical_crossover) : null);
  if (statProof && statProof.dempster_shafer) {
    const statSec = node('div', 'dialog-section');
    statSec.append(node('h3', '', tr('stat.title')));
    const ds = statProof.dempster_shafer || {};
    const sprt = statProof.wald_sprt || {};
    const weib = statProof.weibull_exposure || {};
    const bern = statProof.empirical_bernstein_95 || {};
    const sdl = node('dl', 'dl-grid');
    const sRows = [
      [tr('stat.neff'), tr('stat.neffVal', { neff: Number(statProof.effective_sample_size_n_eff || 0).toFixed(2), clusters: statProof.independent_clusters || 0 })],
      [tr('stat.ds'), tr('stat.dsVal', {
        defect: Math.round(Number(ds.bel_defect || 0) * 100),
        safe: Math.round(Number(ds.bel_safe || 0) * 100),
        unc: Math.round(Number(ds.uncertainty || 0) * 100),
        conf: Math.round(Number(ds.conflict_k || 0) * 100)
      })],
      [tr('stat.sprt'), `LLR ${Number(sprt.llr || 0) >= 0 ? '+' : ''}${Number(sprt.llr || 0).toFixed(2)} [${Number(sprt.lower_bound_b || -2.94).toFixed(2)}, +${Number(sprt.upper_bound_a || 2.94).toFixed(2)}] · ${sprt.decision || 'continue_observing'}`],
      [tr('stat.weibull'), `${Math.round(Number(weib.effective_exposure || 0) * 100)}% (k=${weib.shape_k || 1.6}, η=${weib.scale_eta_hours || 84}h)`],
      [tr('stat.ledger'), tr('stat.ledgerVal', { admitted: statProof.admitted_claims || 0, quarantined: statProof.quarantined_cross_domain || 0 })]
    ];
    if (bern.mean !== null && bern.mean !== undefined) {
      sRows.splice(4, 0, ['Empirical Bernstein (95%)', `${Number(bern.mean).toFixed(2)} [${Number(bern.lower || 0).toFixed(2)}, ${Number(bern.upper || 1).toFixed(2)}] (n=${bern.sample_size || 0})`]);
    }
    sRows.forEach(([k, v]) => sdl.append(node('dt', '', k), node('dd', '', v)));
    statSec.append(sdl);
    body.append(statSec);
  }

  const vHist = item.verdict_history || (item.version === currentData?.drivers?.[vendor]?.version ? currentData?.drivers?.[vendor]?.verdict_history : null) || [];
  if (vHist.length > 1) {
    const vhSec = node('div', 'dialog-section');
    vhSec.append(node('h3', '', tr('dialog.verdictHistory')));
    const vhList = node('ul', 'breakdown-list');
    vHist.forEach((step) => {
      const li = node('li');
      const rLabel = step.risk_level ? tr(`risk.${step.risk_level}`) : '';
      li.append(
        node('span', '', `${localizeAction(step.action)}${rLabel ? ` (${rLabel})` : ''}`),
        node('span', '', formatDate(step.at, true))
      );
      vhList.append(li);
    });
    vhSec.append(vhList);
    body.append(vhSec);
  }

  const meta = node('div', 'dialog-section');
  meta.append(node('h3', '', tr('dialog.meta')));
  const dl = node('dl', 'dl-grid');
  [
    [tr('dialog.version'), item.version || '—'],
    [tr('dialog.release'), formatDate(item.date)],
    [tr('dialog.channel'), localizeChannel(item.channel) || '—'],
    [tr('dialog.build'), item.os_build || '—'],
    [tr('dialog.size'), item.file_size || '—'],
    [tr('dialog.verifiedAt'), formatDate(item.verified_at, true)]
  ].forEach(([k, v]) => {
    dl.append(node('dt', '', k), node('dd', '', v));
  });
  if (item.sha256) {
    dl.append(node('dt', '', 'SHA-256'));
    const shaDd = node('dd');
    shaDd.append(document.createTextNode(`${item.sha256.slice(0, 18)}…`));
    const copyBtn = node('button', 'copy-hash-btn', tr('dialog.copy'));
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(item.sha256);
        copyBtn.textContent = tr('dialog.copied');
        setTimeout(() => { copyBtn.textContent = tr('dialog.copy'); }, 1500);
      } catch (_) {}
    });
    shaDd.append(copyBtn);
    dl.append(shaDd);
  }
  meta.append(dl);
  body.append(meta);

  const foot = node('div', 'link-row mt-1');
  if (item.release_notes_url) {
    const rn = node('button', 'link-btn', tr('dialog.officialNotes'));
    rn.type = 'button';
    rn.addEventListener('click', () => window.driveRadar.openExternal(item.release_notes_url));
    foot.append(rn);
  }
  if (item.official_url) {
    const dlBtn = node('button', 'link-btn muted', tr('dialog.officialPage'));
    dlBtn.type = 'button';
    dlBtn.addEventListener('click', () => window.driveRadar.downloadDriver(item.official_url));
    foot.append(dlBtn);
  }
  if (foot.children.length) body.append(foot);
}

async function openHistoryDialog(vendor, item) {
  const dialog = $('#history-dialog');
  const lang = activeLang();
  const needsEnrich = !item.release_summary?.enriched_at
    || (lang !== 'pt-BR' && !item.release_summary?.translations?.[lang]);
  populateDialog(vendor, item, needsEnrich);
  if (!dialog.open) dialog.showModal();
  if (!needsEnrich || !item.version) return;
  try {
    const enriched = await window.driveRadar.getHistoryEntry(vendor, item.version, lang);
    if (currentData?.history?.[vendor]) {
      const idx = currentData.history[vendor].findIndex((h) => h.version === enriched.version);
      if (idx !== -1) currentData.history[vendor][idx] = enriched;
    }
    if (dialog.open) {
      populateDialog(vendor, enriched, false);
      renderHistory(currentData);
    }
  } catch (_) {
    if (dialog.open) populateDialog(vendor, item, false);
  }
}

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgNode(tag, attrs = {}, text = null) {
  const el = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs).forEach(([k, v]) => {
    if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  });
  if (text !== null && text !== undefined) el.textContent = String(text);
  return el;
}

function renderDashboard(data) {
  const filtersEl = $('#dash-filters');
  const root = $('#dashboard-container');
  if (!root || !filtersEl) return;
  filtersEl.replaceChildren();
  root.replaceChildren();
  if (!data) return;

  const enabledVendors = currentSettings?.vendors || { nvidia: true, amd: true, intel: true, windows: true };
  const baseVendors = Object.keys(LABELS).filter((v) => enabledVendors[v]);
  const activePool = baseVendors.length ? baseVendors : Object.keys(LABELS);

  [['all', tr('history.all')], ...activePool.map((v) => [v, SHORT_LABELS[v]])].forEach(([key, label]) => {
    const btn = node('button', `filter-pill ${activeDashVendor === key ? 'active' : ''}`, label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      activeDashVendor = key;
      renderDashboard(currentData);
    });
    filtersEl.append(btn);
  });

  const targetVendors = activeDashVendor === 'all' || !activePool.includes(activeDashVendor)
    ? activePool
    : [activeDashVendor];

  const assessments = data.advisor?.assessments || {};
  const history = data.history || {};
  const alerts = (data.security_alerts || []).filter((a) => (
    activeDashVendor === 'all' || !(a.vendors || []).length || (a.vendors || []).includes(activeDashVendor)
  ));
  const sources = data.source_audit?.sources || [];

  // 1. Compute real KPIs
  let curRiskSum = 0;
  let curCritCount = 0;
  targetVendors.forEach((v) => {
    const r = resolveRisk(assessments[v]);
    curRiskSum += r.score;
    if (r.level === 'critical' || r.action === 'do_not_install') curCritCount += 1;
  });
  const meanRisk = targetVendors.length ? Math.round(curRiskSum / targetVendors.length) : 0;

  let totalIssues = 0;
  let totalFixes = 0;
  let analyzedCount = 0;
  let nonCritCount = 0;
  targetVendors.forEach((v) => {
    (history[v] || []).forEach((entry) => {
      const rs = entry.release_summary;
      if (!rs) return;
      analyzedCount += 1;
      const r = resolveRisk(rs);
      if (r.level !== 'critical' && r.action !== 'do_not_install') nonCritCount += 1;
      totalIssues += (rs.known_issues || []).length + (rs.critical_reasons || []).length;
      totalFixes += (rs.fixed_issues || []).length;
    });
  });
  const safePct = analyzedCount ? Math.round((nonCritCount / analyzedCount) * 100) : 100;

  const reachableSources = sources.filter((s) => s.status === 'reachable');
  const latencies = reachableSources.map((s) => Number(s.latency_ms || 0)).filter((n) => n > 0).sort((a, b) => a - b);
  const medianLatency = latencies.length ? latencies[Math.floor(latencies.length / 2)] : 0;
  const upPct = sources.length ? Math.round((reachableSources.length / sources.length) * 100) : 0;

  const kpiRow = node('div', 'kpi-strip');
  [
    [tr('dash.kpiRisk'), `${meanRisk}/100`, tr('dash.kpiRiskSub', { crit: curCritCount })],
    [tr('dash.kpiIssues'), String(totalIssues), tr('dash.kpiIssuesSub', { fixed: totalFixes })],
    [tr('dash.kpiSafeRate'), `${safePct}%`, tr('dash.kpiSafeRateSub', { total: analyzedCount })],
    [tr('dash.kpiLatency'), `${medianLatency} ms`, tr('dash.kpiLatencySub', { up: reachableSources.length, total: sources.length, pct: upPct })]
  ].forEach(([eyebrow, val, sub]) => {
    const c = node('div', 'kpi-card');
    c.append(node('small', '', eyebrow), node('strong', '', val), node('span', '', sub));
    kpiRow.append(c);
  });
  root.append(kpiRow);

  // 2. Hero SVG Multi-Line Chart: Risk Score Evolution (0-100)
  const trendCard = node('section', 'dash-card');
  const trendHead = node('div', 'dash-card-head');
  const trendTitles = node('div');
  trendTitles.append(node('h2', '', tr('dash.riskTrendTitle')), node('p', '', tr('dash.riskTrendSub')));
  const trendLegend = node('div', 'chart-legend');
  targetVendors.forEach((v) => {
    const li = node('span', 'legend-item');
    const curVerRaw = String(data.drivers?.[v]?.version || '');
    const curVerShort = v === 'intel' ? curVerRaw.replace(/^32\.0\./, '') : curVerRaw;
    const legLabel = targetVendors.length > 1 && curVerShort
      ? `${SHORT_LABELS[v]} · ${curVerShort}`
      : SHORT_LABELS[v];
    li.append(node('span', `legend-swatch ${v}`), document.createTextNode(legLabel));
    trendLegend.append(li);
  });
  trendHead.append(trendTitles, trendLegend);
  trendCard.append(trendHead);

  const svgW = 820;
  const svgH = 214;
  const padL = 40;
  const padR = 24;
  const padT = 18;
  const padB = 34;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;
  const yForRisk = (val) => padT + plotH - (Math.max(0, Math.min(100, val)) / 100) * plotH;

  const trendSvg = svgNode('svg', { viewBox: `0 0 ${svgW} ${svgH}`, class: 'svg-chart', role: 'img' });
  [0, 25, 55, 80, 100].forEach((lvl) => {
    const y = yForRisk(lvl);
    const cls = lvl === 80 ? 'svg-thresh-crit' : lvl === 55 ? 'svg-thresh-high' : 'svg-grid-line';
    trendSvg.append(
      svgNode('line', { x1: padL, y1: y, x2: svgW - padR, y2: y, class: cls }),
      svgNode('text', { x: padL - 8, y: y + 3, 'text-anchor': 'end', class: 'svg-axis-label' }, String(lvl))
    );
  });

  const vendorSeriesList = targetVendors.map((vendor) => {
    const curVer = data.drivers?.[vendor]?.version;
    const rawItems = (history[vendor] || []).slice(0, 8).reverse();
    const series = rawItems.map((entry) => {
      const useLive = entry.version === curVer && assessments[vendor]?.status === 'ready';
      const r = useLive ? resolveRisk(assessments[vendor]) : (entry.release_summary ? resolveRisk(entry.release_summary) : null);
      return r ? { entry, score: r.score, level: r.level } : null;
    }).filter(Boolean);
    return { vendor, series };
  }).filter((item) => item.series.length > 0);

  const anySeries = vendorSeriesList.length > 0;
  const multiVendorMode = vendorSeriesList.length > 1;
  const maxSlots = anySeries ? Math.max(...vendorSeriesList.map((s) => s.series.length)) : 0;

  if (multiVendorMode && maxSlots > 0) {
    for (let sIdx = 0; sIdx < maxSlots; sIdx += 1) {
      const x = maxSlots === 1 ? padL + plotW / 2 : padL + (sIdx / (maxSlots - 1)) * plotW;
      const tickLabel = sIdx === maxSlots - 1 ? tr('history.current') : `-${maxSlots - 1 - sIdx}`;
      trendSvg.append(svgNode('text', {
        x: x.toFixed(1),
        y: svgH - 9,
        'text-anchor': sIdx === 0 ? 'start' : sIdx === maxSlots - 1 ? 'end' : 'middle',
        class: 'svg-axis-label'
      }, tickLabel));
    }
  }

  vendorSeriesList.forEach(({ vendor, series }) => {
    const offsetSlots = multiVendorMode ? (maxSlots - series.length) : 0;
    const totalSpan = multiVendorMode ? maxSlots : series.length;
    const pts = series.map((pt, idx) => {
      const posIdx = offsetSlots + idx;
      const x = totalSpan === 1 ? padL + plotW / 2 : padL + (posIdx / (totalSpan - 1)) * plotW;
      const y = yForRisk(pt.score);
      return { ...pt, x, y };
    });

    if (pts.length > 1) {
      trendSvg.append(svgNode('polyline', {
        points: pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' '),
        class: `svg-line-${vendor}`
      }));
    }
    pts.forEach((p, idx) => {
      const circle = svgNode('circle', {
        cx: p.x.toFixed(1),
        cy: p.y.toFixed(1),
        r: 4.8,
        class: `svg-dot-${vendor}`
      });
      circle.append(svgNode('title', {}, `${LABELS[vendor]} ${p.entry.version} (${p.entry.date || ''}) — ${p.score}/100`));
      circle.addEventListener('click', () => openHistoryDialog(vendor, p.entry, idx));
      trendSvg.append(circle);
      if (!multiVendorMode) {
        const shortVer = vendor === 'intel' ? String(p.entry.version || '').replace(/^32\.0\./, '') : String(p.entry.version || '');
        trendSvg.append(svgNode('text', {
          x: p.x.toFixed(1),
          y: svgH - 9,
          'text-anchor': idx === 0 ? 'start' : idx === pts.length - 1 ? 'end' : 'middle',
          class: 'svg-axis-label'
        }, shortVer));
      }
    });
  });

  if (anySeries) {
    trendCard.append(trendSvg);
  } else {
    trendCard.append(node('p', 'about-lead', tr('dash.emptyChart')));
  }
  root.append(trendCard);

  // 3. Middle 2-Column Bento: Known Issues vs Fixes Bar Chart + Severity Donut & Defect Taxonomy
  const midGrid = node('div', 'dash-grid-2');

  const barCard = node('section', 'dash-card');
  const barHead = node('div', 'dash-card-head');
  const barTitles = node('div');
  barTitles.append(node('h2', '', tr('dash.issuesChartTitle')), node('p', '', tr('dash.issuesChartSub')));
  const barLegend = node('div', 'chart-legend');
  const legErr = node('span', 'legend-item');
  legErr.append(node('span', 'legend-swatch err'), document.createTextNode(tr('dash.legendIssues')));
  const legFix = node('span', 'legend-item');
  legFix.append(node('span', 'legend-swatch fix'), document.createTextNode(tr('dash.legendFixes')));
  barLegend.append(legErr, legFix);
  barHead.append(barTitles, barLegend);
  barCard.append(barHead);

  const enrichedReleases = [];
  targetVendors.forEach((v) => {
    (history[v] || []).forEach((entry) => {
      if (!entry.release_summary) return;
      const rs = entry.release_summary;
      const errs = (rs.known_issues || []).length + (rs.critical_reasons || []).length;
      const fixes = (rs.fixed_issues || []).length;
      enrichedReleases.push({
        vendor: v,
        entry,
        date: entry.date || '',
        label: v === 'intel' ? String(entry.version || '').replace(/^32\.0\./, '') : String(entry.version || ''),
        errs,
        fixes
      });
    });
  });
  enrichedReleases.sort((a, b) => String(a.date).localeCompare(String(b.date)));
  const recentBars = enrichedReleases.slice(-6);

  if (recentBars.length) {
    const bw = 540;
    const bh = 210;
    const bPadX = 20;
    const bPadB = 34;
    const bPadT = 26;
    const bPlotH = bh - bPadT - bPadB;
    const maxVal = Math.max(4, ...recentBars.map((r) => Math.max(r.errs, r.fixes)));
    const barSvg = svgNode('svg', { viewBox: `0 0 ${bw} ${bh}`, class: 'svg-chart', role: 'img' });
    barSvg.append(svgNode('line', { x1: bPadX, y1: bh - bPadB, x2: bw - bPadX, y2: bh - bPadB, class: 'svg-grid-line' }));
    const slotW = (bw - bPadX * 2) / recentBars.length;
    recentBars.forEach((item, idx) => {
      const cx = bPadX + idx * slotW + slotW / 2;
      const colW = Math.min(16, slotW * 0.24);
      const errH = (item.errs / maxVal) * bPlotH;
      const fixH = (item.fixes / maxVal) * bPlotH;
      const errY = bh - bPadB - errH;
      const fixY = bh - bPadB - fixH;

      const rErr = svgNode('rect', { x: (cx - colW - 2.5).toFixed(1), y: errY.toFixed(1), width: colW, height: Math.max(2, errH).toFixed(1), rx: 3, class: 'svg-bar-err' });
      rErr.append(svgNode('title', {}, `${SHORT_LABELS[item.vendor]} ${item.entry.version}: ${item.errs} ${tr('dash.legendIssues')}`));
      const rFix = svgNode('rect', { x: (cx + 2.5).toFixed(1), y: fixY.toFixed(1), width: colW, height: Math.max(2, fixH).toFixed(1), rx: 3, class: 'svg-bar-fix' });
      rFix.append(svgNode('title', {}, `${SHORT_LABELS[item.vendor]} ${item.entry.version}: ${item.fixes} ${tr('dash.legendFixes')}`));
      barSvg.append(rErr, rFix);
      if (item.errs > 0) {
        barSvg.append(svgNode('text', { x: (cx - colW / 2 - 2.5).toFixed(1), y: (errY - 5).toFixed(1), 'text-anchor': 'middle', class: 'svg-val-label' }, String(item.errs)));
      }
      if (item.fixes > 0) {
        barSvg.append(svgNode('text', { x: (cx + colW / 2 + 2.5).toFixed(1), y: (fixY - 5).toFixed(1), 'text-anchor': 'middle', class: 'svg-val-label' }, String(item.fixes)));
      }
      barSvg.append(svgNode('text', { x: cx.toFixed(1), y: bh - 10, 'text-anchor': 'middle', class: 'svg-axis-label' }, item.label.slice(0, 10)));
    });
    barCard.append(barSvg);
  } else {
    barCard.append(node('p', 'about-lead', tr('dash.emptyChart')));
  }
  midGrid.append(barCard);

  // Right Card: Donut + Defect Categories
  const taxCard = node('section', 'dash-card');
  const taxHead = node('div', 'dash-card-head');
  const taxTitles = node('div');
  taxTitles.append(node('h2', '', tr('dash.taxonomyTitle')), node('p', '', tr('dash.taxonomySub')));
  taxHead.append(taxTitles);
  taxCard.append(taxHead);

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  alerts.forEach((a) => {
    const s = String(a.severity || 'info').toLowerCase();
    if (s === 'critical') sevCounts.critical += 1;
    else if (s === 'high') sevCounts.high += 1;
    else if (s === 'medium') sevCounts.medium += 1;
    else sevCounts.low += 1;
  });
  targetVendors.forEach((v) => {
    const r = resolveRisk(assessments[v]);
    if (r.level === 'critical') sevCounts.critical += 1;
    else if (r.level === 'high') sevCounts.high += 1;
    else if (r.level === 'moderate') sevCounts.medium += 1;
    else sevCounts.low += 1;
  });
  const totalEvents = Math.max(1, sevCounts.critical + sevCounts.high + sevCounts.medium + sevCounts.low);

  const split = node('div', 'taxonomy-split');
  const donutWrap = node('div', 'donut-wrap');
  const donutSvg = svgNode('svg', { viewBox: '0 0 128 128', width: 118, height: 118, role: 'img' });
  const radius = 46;
  const circum = 2 * Math.PI * radius;
  donutSvg.append(svgNode('circle', { cx: 64, cy: 64, r: radius, fill: 'none', stroke: 'var(--line)', 'stroke-width': 13 }));
  let offsetAcc = 0;
  [
    ['critical', 'var(--red)', sevCounts.critical],
    ['high', 'var(--amber)', sevCounts.high],
    ['medium', 'var(--blue)', sevCounts.medium],
    ['low', 'var(--teal)', sevCounts.low]
  ].forEach(([, strokeCol, cnt]) => {
    if (cnt <= 0) return;
    const segLen = (cnt / totalEvents) * circum;
    donutSvg.append(svgNode('circle', {
      cx: 64,
      cy: 64,
      r: radius,
      fill: 'none',
      stroke: strokeCol,
      'stroke-width': 13,
      'stroke-dasharray': `${segLen.toFixed(2)} ${(circum - segLen).toFixed(2)}`,
      'stroke-dashoffset': (-offsetAcc).toFixed(2),
      transform: 'rotate(-90 64 64)'
    }));
    offsetAcc += segLen;
  });
  donutSvg.append(
    svgNode('text', { x: 64, y: 62, 'text-anchor': 'middle', class: 'svg-val-label', 'font-size': '15' }, String(sevCounts.critical + sevCounts.high + sevCounts.medium + sevCounts.low)),
    svgNode('text', { x: 64, y: 76, 'text-anchor': 'middle', class: 'svg-axis-label' }, tr('dash.donutCenter'))
  );
  const dLeg = node('div', 'donut-legend');
  dLeg.append(
    node('span', '', `${tr('sev.critical')}: ${sevCounts.critical}`),
    node('span', '', `${tr('sev.high')}: ${sevCounts.high}`),
    node('span', '', `${tr('sev.medium')}: ${sevCounts.medium}`)
  );
  donutWrap.append(donutSvg, dLeg);

  const catCounts = {
    system_crash: 0,
    regression: 0,
    hotfix_pending: 0,
    hardware_damage: 0,
    preview_channel: 0,
    security_fix: 0
  };
  targetVendors.forEach((v) => {
    (assessments[v]?.risk_assessment?.categories || []).forEach((c) => {
      if (catCounts[c] !== undefined) catCounts[c] += 2;
    });
    (history[v] || []).forEach((h) => {
      const text = [...(h.release_summary?.known_issues || []), ...(h.release_summary?.critical_reasons || [])].join(' ').toLowerCase();
      if (/black screen|tela preta|bsod|boot loop|crash|freeze/.test(text)) catCounts.system_crash += 1;
      if (/fps|stutter|flicker|corrupt|bug|issue|regress/.test(text)) catCounts.regression += 1;
      if (/ssd|wear|overheat|voltage|hardware/.test(text)) catCounts.hardware_damage += 1;
      if (/hotfix/.test(text)) catCounts.hotfix_pending += 1;
      if (/preview|beta|optional/.test(String(h.channel || '').toLowerCase())) catCounts.preview_channel += 1;
      if ((h.release_summary?.fixed_issues || []).some((f) => /cve-|security|vulnerab/i.test(f))) catCounts.security_fix += 1;
    });
  });

  const catList = node('div', 'cat-list');
  const maxCat = Math.max(1, ...Object.values(catCounts));
  Object.entries(catCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .forEach(([catKey, cnt]) => {
      const row = node('div', 'cat-row');
      const head = node('div', 'cat-row-head');
      head.append(node('span', '', tr(`dash.cat.${catKey}`)), node('strong', '', String(cnt)));
      const prog = node('progress', `meter-progress ${catKey === 'system_crash' || catKey === 'hardware_damage' ? 'low' : catKey === 'security_fix' ? '' : 'medium'}`.trim());
      prog.max = maxCat;
      prog.value = Math.max(0, cnt);
      row.append(head, prog);
      catList.append(row);
    });

  split.append(donutWrap, catList);
  taxCard.append(split);
  midGrid.append(taxCard);
  root.append(midGrid);

  // 4. Bottom 2-Column Bento: Vendor Reliability Scorecard + Crossover Network Tier Health
  const botGrid = node('div', 'dash-grid-2');

  const scCard = node('section', 'dash-card');
  const scHead = node('div', 'dash-card-head');
  const scTitles = node('div');
  scTitles.append(node('h2', '', tr('dash.scorecardTitle')), node('p', '', tr('dash.scorecardSub')));
  scHead.append(scTitles);
  scCard.append(scHead);
  const scList = node('div', 'scorecard-list');
  activePool.forEach((v) => {
    const hArr = (history[v] || []).filter((x) => x.release_summary);
    const avgR = hArr.length
      ? Math.round(hArr.reduce((s, x) => s + resolveRisk(x.release_summary).score, 0) / hArr.length)
      : resolveRisk(assessments[v]).score;
    const vErrs = hArr.reduce((s, x) => s + (x.release_summary?.known_issues || []).length, 0);
    const vFixes = hArr.reduce((s, x) => s + (x.release_summary?.fixed_issues || []).length, 0);
    const curRisk = resolveRisk(assessments[v]);

    const row = node('div', 'scorecard-row');
    row.append(node('strong', '', SHORT_LABELS[v]));
    const metrics = node('div', 'scorecard-metrics');
    metrics.append(
      node('span', '', `${tr('dash.avgRiskCol')}: ${avgR}/100`),
      node('span', 'metric-err', `${vErrs} ${tr('dash.legendIssues').toLowerCase()}`),
      node('span', 'metric-fix', `${vFixes} ${tr('dash.legendFixes').toLowerCase()}`)
    );
    row.append(metrics, node('span', `risk-pill risk-${curRisk.level}`, `${curRisk.score}/100`));
    scList.append(row);
  });
  scCard.append(scList);
  botGrid.append(scCard);

  const netCard = node('section', 'dash-card');
  const netHead = node('div', 'dash-card-head');
  const netTitles = node('div');
  netTitles.append(node('h2', '', tr('dash.networkTitle')), node('p', '', tr('dash.networkSub')));
  netHead.append(netTitles);
  netCard.append(netHead);
  const netList = node('div', 'cat-list');
  ['primary', 'authority', 'specialist', 'community'].forEach((tier) => {
    const tSrc = sources.filter((s) => String(s.tier || '').toLowerCase() === tier);
    if (!tSrc.length) return;
    const tUp = tSrc.filter((s) => s.status === 'reachable');
    const avgMs = tUp.length ? Math.round(tUp.reduce((s, x) => s + Number(x.latency_ms || 0), 0) / tUp.length) : 0;
    const pct = Math.round((tUp.length / tSrc.length) * 100);
    const row = node('div', 'cat-row');
    const head = node('div', 'cat-row-head');
    head.append(node('span', '', `${tr(`about.tier.${tier}`)} (${tUp.length}/${tSrc.length})`), node('strong', '', `${avgMs} ms · ${pct}%`));
    const prog = node('progress', `meter-progress ${pct >= 85 ? '' : pct >= 60 ? 'medium' : 'low'}`.trim());
    prog.max = 100;
    prog.value = Math.max(2, pct);
    row.append(head, prog);
    netList.append(row);
  });
  netCard.append(netList);
  botGrid.append(netCard);
  root.append(botGrid);
}

function renderAlerts(data) {
  const alerts = data?.security_alerts || [];
  const filters = $('#alert-filters');
  filters.replaceChildren();
  [['all', tr('history.all')], ...Object.keys(SHORT_LABELS).map((v) => [v, SHORT_LABELS[v]])].forEach(([key, label]) => {
    const count = key === 'all' ? alerts.length : alerts.filter((a) => (a.vendors || []).includes(key)).length;
    const btn = node('button', `filter-pill ${activeAlertVendor === key ? 'active' : ''}`, `${label} (${count})`);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      activeAlertVendor = key;
      renderAlerts(currentData);
    });
    filters.append(btn);
  });

  const list = $('#alert-list');
  list.replaceChildren();
  const filtered = activeAlertVendor === 'all' ? alerts : alerts.filter((a) => (a.vendors || []).includes(activeAlertVendor));
  if (!filtered.length) {
    list.append(node('p', '', tr('alerts.empty')));
    return;
  }
  const sevLabel = {
    critical: tr('sev.critical'),
    high: tr('sev.high'),
    medium: tr('sev.medium'),
    info: tr('sev.info')
  };
  filtered.forEach((a) => {
    const aKey = a.id ? `alert:${a.id}` : '';
    const tally = (aKey && voteState.tallies[aKey]) || a.community || { up: 0, down: 0, signal: 'insufficient' };
    const myVote = aKey ? voteState.myVotes[aKey] : null;
    const isFp = tally.signal === 'likely_false_positive';
    const card = node('article', `alert-card ${a.severity || 'info'}${isFp ? ' likely-fp' : ''}`);
    const vendors = (a.vendors || []).map((v) => SHORT_LABELS[v] || v).join(', ') || 'General';
    card.append(node('div', 'meta', `${sevLabel[a.severity] || 'Info'} · ${vendors} · ${a.source} · ${formatDate(a.published_at)}`));
    const btn = node('button', 'title-btn', a.title || 'Alert');
    btn.type = 'button';
    btn.addEventListener('click', () => window.driveRadar.openExternal(a.link));
    card.append(btn);
    if (a.summary) card.append(node('p', '', a.summary));
    if (a.id) {
      const vBar = node('div', 'alert-vote-bar');
      if (isFp) vBar.append(node('span', 'risk-pill risk-moderate', tr('vote.flaggedFalsePos')));
      const upBtn = node('button', `vote-btn compact up${myVote?.vote === 'up' ? ' active' : ''}`, `✓ ${tr('vote.alertUseful')} (${tally.up || 0})`);
      upBtn.type = 'button';
      const downBtn = node('button', `vote-btn compact down${myVote?.vote === 'down' ? ' active' : ''}`, `✕ ${tr('vote.alertFalsePos')} (${tally.down || 0})`);
      downBtn.type = 'button';
      upBtn.addEventListener('click', () => submitDesktopVote('alert', a.id, 'up', 'useful_alert'));
      downBtn.addEventListener('click', () => submitDesktopVote('alert', a.id, 'down', 'false_positive'));
      vBar.append(upBtn, downBtn);
      card.append(vBar);
    }
    list.append(card);
  });
}

function showSaveToast() {
  const toast = $('#save-toast');
  toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.hidden = true; }, 2000);
}

async function updateSetting(partial) {
  const prevLang = activeLang();
  currentSettings = await window.driveRadar.saveSettings(partial);
  document.documentElement.dataset.theme = currentSettings.theme || 'system';
  if (activeLang() !== prevLang) {
    applyStaticLabels();
    renderAll(currentData);
    renderSettings();
    renderAbout();
  } else {
    updateNavBadges(currentData);
    renderSidebarVersions(currentData);
    renderDrivers(currentData);
    renderDashboard(currentData);
    renderAbout();
  }
  showSaveToast();
}

function makeToggleRow(title, desc, checked, onChange) {
  const row = node('div', 'setting-row');
  const label = node('label');
  label.append(node('strong', '', title), node('small', '', desc));
  const input = node('input');
  input.type = 'checkbox';
  input.checked = Boolean(checked);
  input.addEventListener('change', () => onChange(input.checked));
  row.append(label, input);
  return row;
}

function makeSelectRow(title, desc, value, options, onChange) {
  const row = node('div', 'setting-row');
  const label = node('label');
  label.append(node('strong', '', title), node('small', '', desc));
  const select = node('select');
  options.forEach(([val, text]) => {
    const opt = node('option', '', text);
    opt.value = String(val);
    if (String(val) === String(value)) opt.selected = true;
    select.append(opt);
  });
  select.addEventListener('change', () => onChange(select.value));
  row.append(label, select);
  return row;
}

function renderSettings() {
  if (!currentSettings) return;
  const root = $('#settings-container');
  root.replaceChildren();

  const colLeft = node('div', 'settings-col');
  const colRight = node('div', 'settings-col');

  const gMon = node('section', 'settings-group');
  gMon.append(node('h2', '', tr('settings.monitoring')));
  const vendorRow = node('div', 'setting-row');
  const vLabel = node('label');
  vLabel.append(node('strong', '', tr('settings.vendors')), node('small', '', tr('settings.vendorsDesc')));
  const vChecks = node('div', 'vendor-checks');
  Object.keys(LABELS).forEach((v) => {
    const wrap = node('label', 'vendor-check');
    const cb = node('input');
    cb.type = 'checkbox';
    cb.checked = Boolean(currentSettings.vendors?.[v]);
    cb.addEventListener('change', () => updateSetting({ vendors: { ...currentSettings.vendors, [v]: cb.checked } }));
    wrap.append(cb, document.createTextNode(SHORT_LABELS[v]));
    vChecks.append(wrap);
  });
  vendorRow.append(vLabel, vChecks);
  gMon.append(vendorRow);

  gMon.append(makeSelectRow(
    tr('settings.interval'),
    tr('settings.intervalDesc'),
    currentSettings.pollIntervalMinutes,
    [[15, tr('settings.min15')], [30, tr('settings.min30')], [60, tr('settings.h1')], [180, tr('settings.h3')], [360, tr('settings.h6')]],
    (val) => updateSetting({ pollIntervalMinutes: Number(val) })
  ));
  gMon.append(makeToggleRow(tr('settings.skipBeta'), tr('settings.skipBetaDesc'), currentSettings.ignoreBetaPreview, (v) => updateSetting({ ignoreBetaPreview: v })));
  gMon.append(makeToggleRow(tr('settings.notifyConflicts'), tr('settings.notifyConflictsDesc'), currentSettings.notifyConflicts, (v) => updateSetting({ notifyConflicts: v })));
  gMon.append(makeToggleRow(tr('settings.notifyEscalation'), tr('settings.notifyEscalationDesc'), currentSettings.notifyEscalation !== false, (v) => updateSetting({ notifyEscalation: v })));
  colLeft.append(gMon);

  const gTray = node('section', 'settings-group');
  gTray.append(node('h2', '', tr('settings.trayGroup')));
  gTray.append(makeToggleRow(tr('settings.startup'), tr('settings.startupDesc'), currentSettings.launchAtStartup, (v) => updateSetting({ launchAtStartup: v })));
  gTray.append(makeToggleRow(tr('settings.startMin'), tr('settings.startMinDesc'), currentSettings.startMinimized, (v) => updateSetting({ startMinimized: v })));
  gTray.append(makeToggleRow(tr('settings.closeTray'), tr('settings.closeTrayDesc'), currentSettings.closeToTray, (v) => updateSetting({ closeToTray: v })));
  gTray.append(makeToggleRow(tr('settings.minTray'), tr('settings.minTrayDesc'), currentSettings.minimizeToTray, (v) => updateSetting({ minimizeToTray: v })));
  colLeft.append(gTray);

  const gApp = node('section', 'settings-group');
  gApp.append(node('h2', '', tr('settings.appGroup')));
  gApp.append(makeSelectRow(
    tr('settings.language'),
    tr('settings.languageDesc'),
    currentSettings.language || 'system',
    [
      ['system', tr('settings.langSystem')],
      ['pt-BR', 'Português (BR)'],
      ['en', 'English'],
      ['es', 'Español'],
      ['fr', 'Français']
    ],
    (v) => updateSetting({ language: v })
  ));
  gApp.append(makeSelectRow(
    tr('settings.theme'),
    tr('settings.themeDesc'),
    currentSettings.theme,
    [
      ['system', tr('settings.themeSystem')],
      ['dark', tr('settings.themeDark')],
      ['light', tr('settings.themeLight')],
      ['midnight', tr('settings.themeMidnight')],
      ['nord', tr('settings.themeNord')],
      ['forest', tr('settings.themeForest')],
      ['sand', tr('settings.themeSand')]
    ],
    (v) => updateSetting({ theme: v })
  ));
  gApp.append(makeToggleRow(tr('settings.autoCheck'), tr('settings.autoCheckDesc'), currentSettings.autoCheckUpdates, (v) => updateSetting({ autoCheckUpdates: v })));
  gApp.append(makeToggleRow(tr('settings.autoDl'), tr('settings.autoDlDesc'), currentSettings.autoDownloadUpdates, (v) => updateSetting({ autoDownloadUpdates: v })));

  const updBox = node('div', 'updater-box');
  const updInfo = node('div');
  updInfo.append(node('strong', '', `DriveRadar v${currentAppInfo?.version || ''}`));
  const updMsg = node('small', '', currentAppInfo?.updater?.message || '');
  updMsg.id = 'settings-updater-msg';
  updInfo.append(updMsg);
  const updActions = node('div', 'banner-actions');
  const checkBtn = node('button', 'btn-outline', tr('settings.checkBtn'));
  checkBtn.type = 'button';
  checkBtn.addEventListener('click', () => runManualUpdateCheck(checkBtn));
  const installBtn = node('button', 'btn-accent', tr('banner.install'));
  installBtn.type = 'button';
  installBtn.id = 'settings-updater-install';
  installBtn.hidden = currentAppInfo?.updater?.state !== 'downloaded';
  installBtn.addEventListener('click', () => window.driveRadar.installAppUpdate());
  updActions.append(installBtn, checkBtn);
  updBox.append(updInfo, updActions);
  gApp.append(updBox);
  colRight.append(gApp);

  const gNotif = node('section', 'settings-group');
  gNotif.append(node('h2', '', tr('settings.notifications')));
  gNotif.append(makeToggleRow(tr('settings.notifEnable'), tr('settings.notifEnableDesc'), currentSettings.notificationsEnabled, (v) => updateSetting({ notificationsEnabled: v })));
  gNotif.append(makeToggleRow(tr('settings.notifSound'), tr('settings.notifSoundDesc'), currentSettings.notificationSound, (v) => updateSetting({ notificationSound: v })));
  gNotif.append(makeSelectRow(
    tr('settings.secLevel'),
    tr('settings.secLevelDesc'),
    currentSettings.securitySeverity,
    [['off', tr('settings.secOff')], ['critical', tr('settings.secCrit')], ['high', tr('settings.secHigh')], ['all', tr('settings.secAll')]],
    (v) => updateSetting({ securitySeverity: v })
  ));

  const qRow = node('div', `setting-row${currentSettings.quietHoursEnabled ? '' : ' dimmed'}`);
  const qLabel = node('label');
  qLabel.append(node('strong', '', tr('settings.quietRange')), node('small', '', tr('settings.quietRangeDesc')));
  const range = node('div', 'time-range');
  const tStart = node('input'); tStart.type = 'time'; tStart.value = currentSettings.quietHoursStart;
  const tEnd = node('input'); tEnd.type = 'time'; tEnd.value = currentSettings.quietHoursEnd;
  tStart.disabled = !currentSettings.quietHoursEnabled;
  tEnd.disabled = !currentSettings.quietHoursEnabled;
  tStart.addEventListener('change', () => updateSetting({ quietHoursStart: tStart.value }));
  tEnd.addEventListener('change', () => updateSetting({ quietHoursEnd: tEnd.value }));
  range.append(tStart, document.createTextNode(tr('settings.until')), tEnd);
  qRow.append(qLabel, range);

  gNotif.append(makeToggleRow(tr('settings.quiet'), tr('settings.quietDesc'), currentSettings.quietHoursEnabled, (v) => {
    qRow.classList.toggle('dimmed', !v);
    tStart.disabled = !v;
    tEnd.disabled = !v;
    updateSetting({ quietHoursEnabled: v });
  }));
  gNotif.append(qRow);

  const testRow = node('div', 'setting-row');
  const testLbl = node('label');
  testLbl.append(node('strong', '', tr('settings.testTitle')), node('small', '', tr('settings.testDesc')));
  const testBtn = node('button', 'btn-outline', tr('settings.testBtn'));
  testBtn.type = 'button';
  testBtn.addEventListener('click', () => window.driveRadar.testNotification());
  testRow.append(testLbl, testBtn);
  gNotif.append(testRow);
  colRight.append(gNotif);

  root.append(colLeft, colRight);
}

function populateAboutSourcesList(listEl, filtersEl, summaryEl) {
  const audit = currentData?.source_audit || {};
  const sources = audit.sources || [];
  if (summaryEl) {
    summaryEl.textContent = tr('about.sourcesSummary', {
      reachable: audit.reachable_sources || sources.filter((s) => s.status === 'reachable').length,
      configured: audit.configured_sources || sources.length,
      publishers: audit.independent_publishers || 0
    });
  }
  if (filtersEl) {
    filtersEl.replaceChildren();
    const counts = {
      all: sources.length,
      reachable: sources.filter((s) => s.status === 'reachable').length,
      matched: sources.filter((s) => (s.matched_versions || []).length > 0).length,
      unavailable: sources.filter((s) => s.status !== 'reachable').length
    };
    [
      ['all', tr('about.sourcesAll', { count: counts.all })],
      ['reachable', tr('about.sourcesReachable', { count: counts.reachable })],
      ['matched', tr('about.sourcesMatched', { count: counts.matched })],
      ['unavailable', tr('about.sourcesDown', { count: counts.unavailable })]
    ].forEach(([key, label]) => {
      const btn = node('button', `filter-pill ${activeAboutSourceFilter === key ? 'active' : ''}`, label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        activeAboutSourceFilter = key;
        populateAboutSourcesList(listEl, filtersEl, summaryEl);
      });
      filtersEl.append(btn);
    });
  }
  if (!listEl) return;
  listEl.replaceChildren();
  const q = aboutSourceSearch.trim().toLowerCase();
  const filtered = sources.filter((s) => {
    if (activeAboutSourceFilter === 'reachable' && s.status !== 'reachable') return false;
    if (activeAboutSourceFilter === 'matched' && !(s.matched_versions || []).length) return false;
    if (activeAboutSourceFilter === 'unavailable' && s.status === 'reachable') return false;
    if (q) {
      const hay = `${s.name || ''} ${s.publisher || ''} ${s.tier || ''} ${(s.matched_versions || []).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    listEl.append(node('p', 'about-lead', tr('about.sourcesEmpty')));
    return;
  }

  filtered.forEach((src) => {
    const item = node('div', 'source-item');
    const main = node('div', 'source-main');
    const linkBtn = node('button', 'source-link', `${src.name} ↗`);
    linkBtn.type = 'button';
    linkBtn.title = src.url || src.name;
    linkBtn.addEventListener('click', () => window.driveRadar.openExternal(src.url));
    const tierKey = `about.tier.${String(src.tier || '').toLowerCase()}`;
    const tierLabel = tr(tierKey) !== tierKey ? tr(tierKey) : (src.tier || '');
    const matches = (src.matched_versions || []).length ? ` · Match: ${src.matched_versions.join(', ')}` : '';
    main.append(linkBtn, node('small', '', `${src.publisher || src.name} · ${tierLabel}${matches}`));
    const isUp = src.status === 'reachable';
    const statusLabel = isUp
      ? `${src.latency_ms ?? 0} ms`
      : `${tr('about.sourceOffline')}${src.http_status ? ` (${src.http_status})` : ''}`;
    const badge = node('span', `source-status ${isUp ? 'reachable' : 'unavailable'}`, statusLabel);
    item.append(main, badge);
    listEl.append(item);
  });
}

function renderAbout() {
  const root = $('#about-container');
  if (!root) return;
  if (document.activeElement?.id === 'about-source-search') {
    populateAboutSourcesList($('#about-sources-list'), $('#about-source-filters'), $('#about-sources-summary'));
    return;
  }
  root.replaceChildren();

  const topGrid = node('div', 'about-top-grid');

  const methodSec = node('section', 'settings-group');
  methodSec.append(node('p', 'about-eyebrow', tr('about.methodEyebrow')));
  methodSec.append(node('h2', '', tr('about.confidenceTitle')));
  methodSec.append(node('p', 'about-lead', tr('about.confidenceCopy')));
  const mList = node('ul', 'method-list');
  [
    ['primary', tr('about.rulePrimary')],
    ['independent', tr('about.ruleCorrob')],
    ['conflict', tr('about.ruleConflict')],
    ['stale', tr('about.ruleStale')]
  ].forEach(([tone, text]) => {
    const li = node('li');
    li.append(node('span', `method-dot ${tone}`), node('span', '', text));
    mList.append(li);
  });
  methodSec.append(mList);
  methodSec.append(node('p', 'about-tip', tr('about.waitTip')));
  topGrid.append(methodSec);

  const riskSec = node('section', 'settings-group');
  riskSec.append(node('p', 'about-eyebrow', tr('drivers.rec')));
  riskSec.append(node('h2', '', tr('about.riskTitle')));
  riskSec.append(node('p', 'about-lead', tr('about.riskCopy')));
  const rList = node('ul', 'method-list');
  [
    ['critical', tr('about.riskCritical')],
    ['stale', tr('about.riskHigh')],
    ['independent', tr('about.riskModerate')],
    ['independent', tr('about.riskObserve')],
    ['primary', tr('about.riskLow')]
  ].forEach(([tone, text]) => {
    const li = node('li');
    li.append(node('span', `method-dot ${tone}`), node('span', '', text));
    rList.append(li);
  });
  riskSec.append(rList);
  topGrid.append(riskSec);
  root.append(topGrid);

  const sourcesSec = node('section', 'settings-group');
  sourcesSec.id = 'about-sources-card';
  const sHead = node('div', 'sources-head');
  const sTitleWrap = node('div');
  sTitleWrap.append(node('p', 'about-eyebrow', tr('about.sourcesEyebrow')), node('h2', '', tr('about.sourcesTitle')));
  const summaryEl = node('p', '', '');
  summaryEl.id = 'about-sources-summary';
  sTitleWrap.append(summaryEl);
  sHead.append(sTitleWrap);
  sourcesSec.append(sHead);

  const sToolbar = node('div', 'toolbar');
  const filtersEl = node('div', 'filter-pills');
  filtersEl.id = 'about-source-filters';
  const searchInput = node('input', 'search-input');
  searchInput.id = 'about-source-search';
  searchInput.type = 'search';
  searchInput.placeholder = tr('about.sourcesSearch');
  searchInput.value = aboutSourceSearch;
  const listEl = node('div', 'sources-grid');
  listEl.id = 'about-sources-list';
  searchInput.addEventListener('input', () => {
    aboutSourceSearch = searchInput.value || '';
    populateAboutSourcesList(listEl, filtersEl, summaryEl);
  });
  sToolbar.append(filtersEl, searchInput);
  sourcesSec.append(sToolbar, listEl);
  populateAboutSourcesList(listEl, filtersEl, summaryEl);
  root.append(sourcesSec);

  const appSec = node('section', 'settings-group');
  const appRow = node('div', 'app-meta-row');
  const appLeft = node('div');
  appLeft.append(node('h2', '', tr('about.appGroup')), node('p', 'about-lead', tr('about.appDesc')));
  const baseUrl = currentAppInfo?.defaultApiUrl || 'https://optlabs.com.br/driveradar';
  const statsStrip = node('div', 'app-stats-strip');
  [
    [tr('about.version'), `v${currentAppInfo?.version || '2.0.0'}`],
    [tr('about.platform'), currentAppInfo?.platform === 'win32' ? 'Windows (Electron)' : (currentAppInfo?.platform || 'Windows')],
    [tr('about.server'), baseUrl]
  ].forEach(([k, v]) => {
    const st = node('div', 'app-stat');
    st.append(node('small', '', k), node('strong', '', v));
    statsStrip.append(st);
  });
  appLeft.append(statsStrip);

  const links = node('div', 'about-links');
  [
    [tr('about.openWeb'), `${baseUrl}/`],
    [tr('about.privacy'), `${baseUrl}/privacidade`],
    [tr('about.terms'), `${baseUrl}/termos`]
  ].forEach(([label, href]) => {
    const btn = node('button', 'btn-outline', label);
    btn.type = 'button';
    btn.addEventListener('click', () => window.driveRadar.openExternal(href));
    links.append(btn);
  });
  appRow.append(appLeft, links);
  appSec.append(appRow);
  root.append(appSec);
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(0)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${n} B`;
}

function renderDownloadBanner(status) {
  const banner = $('#download-banner');
  const text = $('#download-banner-text');
  const prog = $('#download-banner-progress');
  const revealBtn = $('#download-reveal');
  const cancelBtn = $('#download-cancel');
  const dismissBtn = $('#download-dismiss');
  if (!banner || !status || status.state === 'idle') {
    if (banner) banner.hidden = true;
    return;
  }
  banner.hidden = false;
  const file = status.filename || 'driver.exe';
  if (status.state === 'starting') {
    text.textContent = tr('dl.starting', { file });
    prog.hidden = false;
    prog.value = 2;
    revealBtn.hidden = true;
    cancelBtn.hidden = false;
    dismissBtn.hidden = true;
  } else if (status.state === 'progress') {
    text.textContent = tr('dl.progress', {
      file,
      percent: status.percent || 0,
      done: formatBytes(status.receivedBytes),
      total: status.totalBytes ? formatBytes(status.totalBytes) : '…'
    });
    prog.hidden = false;
    prog.value = Math.max(2, Number(status.percent || 0));
    revealBtn.hidden = true;
    cancelBtn.hidden = false;
    dismissBtn.hidden = true;
  } else if (status.state === 'completed') {
    text.textContent = tr('dl.completed', { file });
    prog.hidden = true;
    revealBtn.hidden = false;
    cancelBtn.hidden = true;
    dismissBtn.hidden = false;
  } else if (status.state === 'failed') {
    text.textContent = tr('dl.failed', { file });
    prog.hidden = true;
    revealBtn.hidden = true;
    cancelBtn.hidden = true;
    dismissBtn.hidden = false;
  }
}

// Manual "Check for updates": visible busy state + always-fresh result line,
// so repeating a check that returns the same answer still gives feedback.
async function runManualUpdateCheck(btn) {
  const label = btn.textContent;
  const msgEl = $('#settings-updater-msg');
  btn.disabled = true;
  btn.textContent = tr('upd.checking');
  if (msgEl) {
    msgEl.classList.remove('updater-msg-flash', 'updater-msg-error');
    msgEl.textContent = tr('upd.checking');
  }
  let status = null;
  try {
    status = await window.driveRadar.checkAppUpdates();
  } catch (err) {
    status = { state: 'error', message: tr('upd.error', { msg: err?.message || 'network' }) };
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
  if (msgEl && status?.message) {
    const time = new Date().toLocaleTimeString(activeLang(), { hour: '2-digit', minute: '2-digit' });
    msgEl.textContent = `${status.message} · ${time}`;
    void msgEl.offsetWidth;
    msgEl.classList.add(status.state === 'error' ? 'updater-msg-error' : 'updater-msg-flash');
  }
  if (status && ['available', 'downloading', 'downloaded'].includes(status.state)) {
    renderUpdaterBanner(status);
  }
}

function renderUpdaterBanner(status) {
  const banner = $('#update-banner');
  const text = $('#update-banner-text');
  const prog = $('#update-banner-progress');
  const dlBtn = $('#banner-download');
  const instBtn = $('#banner-install');
  const msgEl = $('#settings-updater-msg');
  const settingsInstBtn = $('#settings-updater-install');
  if (msgEl && status?.message) msgEl.textContent = status.message;
  if (settingsInstBtn) settingsInstBtn.hidden = status?.state !== 'downloaded';

  if (!status || !['available', 'downloading', 'downloaded', 'error'].includes(status.state)) {
    banner.hidden = true;
    return;
  }
  if (status.state === 'error' && banner.hidden) {
    return;
  }
  banner.hidden = false;
  text.textContent = status.message || '';
  if (prog) {
    prog.hidden = status.state !== 'downloading';
    if (status.state === 'downloading') {
      prog.value = Math.max(3, Number(status.percent || 0));
    }
  }
  dlBtn.disabled = status.state === 'downloading';
  dlBtn.hidden = status.state !== 'available';
  instBtn.hidden = status.state !== 'downloaded';
}

function renderAll(data) {
  currentData = data;
  renderSyncMeta(data);
  renderSidebarVersions(data);
  if (!data) return;
  updateNavBadges(data);
  renderDrivers(data);
  renderDashboard(data);
  renderHistory(data);
  renderAlerts(data);
  renderAbout();
}

document.addEventListener('DOMContentLoaded', async () => {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  $('#btn-refresh').addEventListener('click', async () => {
    const btn = $('#btn-refresh');
    btn.disabled = true;
    try {
      const [data, sysInfo] = await Promise.all([
        window.driveRadar.refreshNow(),
        window.driveRadar.getInstalledVersions(true).catch(() => localSystem)
      ]);
      if (sysInfo) localSystem = sysInfo;
      renderAll(data);
    } finally {
      btn.disabled = false;
    }
  });
  $('#btn-rescan-local')?.addEventListener('click', async () => {
    const info = await window.driveRadar.getInstalledVersions(true).catch(() => null);
    if (info) {
      localSystem = info;
      renderSidebarVersions(currentData);
      if (currentData) renderDrivers(currentData);
    }
  });
  $('#history-search').addEventListener('input', (e) => {
    historySearch = e.target.value || '';
    if (currentData) renderHistory(currentData);
  });
  $('#dialog-close').addEventListener('click', () => $('#history-dialog').close());
  $('#history-dialog').addEventListener('click', (e) => {
    if (e.target === $('#history-dialog')) $('#history-dialog').close();
  });
  $('#banner-download').addEventListener('click', () => {
    $('#banner-download').disabled = true;
    window.driveRadar.downloadAppUpdate();
  });
  $('#banner-install').addEventListener('click', () => window.driveRadar.installAppUpdate());
  $('#download-reveal').addEventListener('click', () => window.driveRadar.revealDownloadedFile());
  $('#download-cancel').addEventListener('click', () => window.driveRadar.cancelDriverDownload());
  $('#download-dismiss').addEventListener('click', () => { $('#download-banner').hidden = true; });

  window.driveRadar.onDataUpdated((data) => renderAll(data));
  window.driveRadar.onInstalledUpdated((info) => {
    if (info) {
      localSystem = info;
      renderSidebarVersions(currentData);
      if (currentData) renderDrivers(currentData);
    }
  });
  window.driveRadar.onUpdaterStatus((status) => renderUpdaterBanner(status));
  window.driveRadar.onDownloadStatus((status) => renderDownloadBanner(status));
  window.driveRadar.onNavigate((tab) => switchTab(tab));

  currentSettings = await window.driveRadar.getSettings();
  document.documentElement.dataset.theme = currentSettings.theme || 'system';
  currentAppInfo = await window.driveRadar.getAppInfo();
  $('#app-version').textContent = `v${currentAppInfo?.version || '1.3.0'}`;
  applyStaticLabels();
  renderSettings();
  renderAbout();
  renderUpdaterBanner(currentAppInfo?.updater);
  window.driveRadar.getInstalledVersions(false)
    .then((info) => {
      if (info) {
        localSystem = info;
        renderSidebarVersions(currentData);
        if (currentData) renderDrivers(currentData);
      }
    })
    .catch(() => {});

  try {
    const data = await window.driveRadar.getData();
    renderAll(data);
    refreshVoteSession();
  } catch (_) {
    $('#sync-status').textContent = tr('sync.error');
  }
});
