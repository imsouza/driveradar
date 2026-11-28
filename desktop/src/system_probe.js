'use strict';

const path = require('path');
const { execFile } = require('child_process');

const CACHE_TTL_MS = 60_000;
let cachedProbe = null;
let cachedAt = 0;
let inflightPromise = null;

const STATIC_WIN_PROBE_PS1 = [
  "$ErrorActionPreference = 'SilentlyContinue'",
  "$gpus = @(Get-CimInstance -ClassName Win32_VideoController -Property Name,AdapterCompatibility,DriverVersion | Select-Object Name,AdapterCompatibility,DriverVersion)",
  "$regDisplay = @()",
  "$classPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}'",
  "if (Test-Path $classPath) {",
  "  Get-ChildItem -Path $classPath | Where-Object { $_.PSChildName -match '^\\d{4}$' } | ForEach-Object {",
  "    $p = Get-ItemProperty -Path $_.PSPath",
  "    if ($p.DriverDesc -or $p.ProviderName) {",
  "      $regDisplay += [pscustomobject]@{",
  "        desc = [string]$p.DriverDesc",
  "        provider = [string]$p.ProviderName",
  "        driverVersion = [string]$p.DriverVersion",
  "        radeonVersion = [string]$p.RadeonSoftwareVersion",
  "        catalystVersion = [string]$p.Catalyst_Version",
  "        releaseVersion = [string]$p.ReleaseVersion",
  "      }",
  "    }",
  "  }",
  "}",
  "$amdCn = ''",
  "if (Test-Path 'HKLM:\\SOFTWARE\\AMD\\CN') {",
  "  $amdCn = [string](Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\AMD\\CN').RadeonSoftwareVersion",
  "}",
  "$nt = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
  "$hotfixes = @(Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 25 -ExpandProperty HotFixID)",
  "[pscustomobject]@{",
  "  gpus = $gpus",
  "  regDisplay = $regDisplay",
  "  amdCnVersion = $amdCn",
  "  win = [pscustomobject]@{",
  "    productName = [string]$nt.ProductName",
  "    displayVersion = [string]$nt.DisplayVersion",
  "    currentBuild = [string]($nt.CurrentBuild, $nt.CurrentBuildNumber | Where-Object { $_ } | Select-Object -First 1)",
  "    ubr = [string]$nt.UBR",
  "    hotfixes = $hotfixes",
  "  }",
  "} | ConvertTo-Json -Depth 4 -Compress"
].join('\n');

function execFileSafe(bin, args, timeoutMs = 6000) {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      { windowsHide: true, timeout: timeoutMs, maxBuffer: 512 * 1024 },
      (err, stdout) => {
        if (err) return resolve('');
        resolve(String(stdout || '').trim());
      }
    );
  });
}

function normalizeNvidiaWddmToPublic(rawVer) {
  const clean = String(rawVer || '').trim();
  if (!clean) return null;
  if (/^\d{3}\.\d{2}$/.test(clean)) return clean;
  const parts = clean.split('.');
  if (parts.length === 4) {
    const tailDigits = `${parts[2]}${parts[3].padStart(4, '0')}`.replace(/\D+/g, '');
    if (tailDigits.length >= 5) {
      const five = tailDigits.slice(-5);
      return `${five.slice(0, 3)}.${five.slice(3)}`;
    }
  }
  const digits = clean.replace(/\D+/g, '');
  if (digits.length >= 5) {
    const five = digits.slice(-5);
    return `${five.slice(0, 3)}.${five.slice(3)}`;
  }
  return null;
}

function parseNvidiaSmiOutput(smiOut) {
  const lines = String(smiOut || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    const idx = line.lastIndexOf(',');
    if (idx === -1) continue;
    const gpuName = line.slice(0, idx).trim();
    const ver = line.slice(idx + 1).trim();
    if (/^\d{3}\.\d{2}$/.test(ver)) {
      return { name: gpuName || 'NVIDIA GPU', version: ver };
    }
  }
  return null;
}

function parseAmdAdrenalinVersion(regEntries, amdCnVersion, wddmVersion) {
  const candidates = [];
  (regEntries || []).forEach((r) => {
    if (r?.radeonVersion) candidates.push(r.radeonVersion);
    if (r?.catalystVersion) candidates.push(r.catalystVersion);
  });
  if (amdCnVersion) candidates.push(amdCnVersion);
  for (const cand of candidates) {
    const m = String(cand || '').match(/\b(\d{2}\.\d{1,2}\.\d{1,2})\b/);
    if (m) return m[1];
  }
  for (const r of (regEntries || [])) {
    const m = String(r?.releaseVersion || '').match(/^(\d{2}\.\d{1,2}(?:\.\d{1,2})?)/);
    if (m) return m[1];
  }
  const cleanWddm = String(wddmVersion || '').trim();
  return cleanWddm || null;
}

function parseIntelGraphicsVersion(rawVer) {
  const clean = String(rawVer || '').trim();
  if (!clean) return null;
  const m = clean.match(/(\d+\.\d+\.\d+\.\d+)/);
  if (m) return m[1];
  return clean;
}

function parseVersionNumbers(vendor, rawVer) {
  const s = String(rawVer || '').trim();
  if (!s) return null;
  if (vendor === 'intel') {
    const norm = s.split('.').length === 2 ? `32.0.${s}` : s;
    const nums = norm.match(/\d+/g);
    return nums ? nums.map(Number) : null;
  }
  if (vendor === 'windows') {
    if (/^KB\d+$/i.test(s)) return [Number(s.replace(/\D+/g, ''))];
    const b = s.replace(/^Build\s+/i, '').match(/\d+/g);
    return b ? b.map(Number) : null;
  }
  const nums = s.match(/\d+/g);
  return nums ? nums.map(Number) : null;
}

function compareVersionTuples(vendor, installedVer, targetVer) {
  const a = parseVersionNumbers(vendor, installedVer);
  const b = parseVersionNumbers(vendor, targetVer);
  if (!a || !b || !a.length || !b.length) return null;
  if (vendor === 'windows' && /^KB/i.test(String(installedVer || '')) !== /^KB/i.test(String(targetVer || ''))) {
    return null;
  }
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const av = a[i] || 0;
    const bv = b[i] || 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

function parseProbePayload(rawPayload, nvidiaSmiOut = '') {
  const empty = {
    nvidia: { detected: false, version: null, rawWddm: null, name: null },
    amd: { detected: false, version: null, rawWddm: null, name: null },
    intel: { detected: false, version: null, rawWddm: null, name: null },
    windows: { detected: false, version: null, osBuild: null, displayVersion: null, productName: null, hotfixes: [] }
  };

  let data = rawPayload;
  if (typeof rawPayload === 'string') {
    try {
      data = JSON.parse(rawPayload);
    } catch (_) {
      data = null;
    }
  }
  const gpus = Array.isArray(data?.gpus) ? data.gpus : [];
  const regDisplay = Array.isArray(data?.regDisplay) ? data.regDisplay : [];

  // NVIDIA
  const smi = parseNvidiaSmiOutput(nvidiaSmiOut);
  const nvGpu = gpus.find((g) => /nvidia/i.test(`${g?.Name || ''} ${g?.AdapterCompatibility || ''}`));
  const nvReg = regDisplay.find((r) => /nvidia/i.test(`${r?.desc || ''} ${r?.provider || ''}`));
  if (smi || nvGpu || nvReg) {
    const rawWddm = nvGpu?.DriverVersion || nvReg?.driverVersion || null;
    const pubVer = smi?.version || normalizeNvidiaWddmToPublic(rawWddm);
    empty.nvidia = {
      detected: Boolean(pubVer),
      version: pubVer,
      rawWddm,
      name: smi?.name || nvGpu?.Name || nvReg?.desc || 'NVIDIA GPU'
    };
  }

  // AMD
  const amdGpu = gpus.find((g) => /\b(amd|radeon|advanced micro devices)\b/i.test(`${g?.Name || ''} ${g?.AdapterCompatibility || ''}`));
  const amdRegs = regDisplay.filter((r) => /\b(amd|radeon|advanced micro devices|ati)\b/i.test(`${r?.desc || ''} ${r?.provider || ''}`));
  if (amdGpu || amdRegs.length) {
    const rawWddm = amdGpu?.DriverVersion || amdRegs[0]?.driverVersion || null;
    const adrenalinVer = parseAmdAdrenalinVersion(amdRegs, data?.amdCnVersion, rawWddm);
    empty.amd = {
      detected: Boolean(adrenalinVer),
      version: adrenalinVer,
      rawWddm,
      name: amdGpu?.Name || amdRegs[0]?.desc || 'AMD Radeon'
    };
  }

  // Intel
  const intelGpu = gpus.find((g) => /\b(intel|arc|iris|uhd graphics)\b/i.test(`${g?.Name || ''} ${g?.AdapterCompatibility || ''}`));
  const intelReg = regDisplay.find((r) => /\bintel\b/i.test(`${r?.desc || ''} ${r?.provider || ''}`));
  if (intelGpu || intelReg) {
    const rawWddm = intelGpu?.DriverVersion || intelReg?.driverVersion || null;
    const intelVer = parseIntelGraphicsVersion(rawWddm);
    empty.intel = {
      detected: Boolean(intelVer),
      version: intelVer,
      rawWddm,
      name: intelGpu?.Name || intelReg?.desc || 'Intel Graphics'
    };
  }

  // Windows
  const win = data?.win;
  if (win && win.currentBuild) {
    const osBuild = win.ubr ? `${win.currentBuild}.${win.ubr}` : String(win.currentBuild);
    const hotfixes = (Array.isArray(win.hotfixes) ? win.hotfixes : [])
      .map((h) => String(h || '').trim().toUpperCase())
      .filter((h) => /^KB\d{5,9}$/.test(h));
    empty.windows = {
      detected: true,
      version: hotfixes[0] || `Build ${osBuild}`,
      osBuild,
      displayVersion: win.displayVersion || null,
      productName: win.productName || 'Windows',
      hotfixes
    };
  }

  return {
    supported: process.platform === 'win32' || Boolean(smi || gpus.length || win?.currentBuild),
    platform: process.platform,
    scannedAt: Date.now(),
    vendors: empty
  };
}

async function runNvidiaSmi() {
  const primary = await execFileSafe('nvidia-smi', ['--query-gpu=name,driver_version', '--format=csv,noheader,nounits'], 3500);
  if (primary) return primary;
  if (process.platform === 'win32') {
    const sysRoot = process.env.SystemRoot || 'C:\\Windows';
    const sys32Smi = path.join(sysRoot, 'System32', 'nvidia-smi.exe');
    const alt = await execFileSafe(sys32Smi, ['--query-gpu=name,driver_version', '--format=csv,noheader,nounits'], 3500);
    if (alt) return alt;
  }
  return '';
}

async function probeInstalledSystem({ force = false } = {}) {
  if (!force && cachedProbe && (Date.now() - cachedAt) < CACHE_TTL_MS) {
    return cachedProbe;
  }
  if (inflightPromise) return inflightPromise;

  inflightPromise = (async () => {
    try {
      if (process.platform !== 'win32') {
        const smiOnly = await runNvidiaSmi();
        const result = parseProbePayload(null, smiOnly);
        cachedProbe = result;
        cachedAt = Date.now();
        return result;
      }
      const [psOut, smiOut] = await Promise.all([
        execFileSafe('powershell.exe', ['-NoProfile', '-NonInteractive', '-NoLogo', '-Command', STATIC_WIN_PROBE_PS1], 8000),
        runNvidiaSmi()
      ]);
      const result = parseProbePayload(psOut, smiOut);
      cachedProbe = result;
      cachedAt = Date.now();
      return result;
    } finally {
      inflightPromise = null;
    }
  })();

  return inflightPromise;
}

module.exports = {
  compareVersionTuples,
  normalizeNvidiaWddmToPublic,
  parseAmdAdrenalinVersion,
  parseIntelGraphicsVersion,
  parseNvidiaSmiOutput,
  parseProbePayload,
  probeInstalledSystem
};
