'use strict';

const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const CACHE_TTL_MS = 60_000;
let cachedProbe = null;
let cachedAt = 0;
let inflightPromise = null;

// Fast single-line CIM GPU + Windows Update History COM query (zero slow Get-HotFix WMI calls)
const FAST_GPU_AND_WU_PS1 = [
  "$ErrorActionPreference='SilentlyContinue'",
  "$g=@(Get-CimInstance -ClassName Win32_VideoController -Property Name,AdapterCompatibility,DriverVersion,Status | Select-Object Name,AdapterCompatibility,DriverVersion,Status)",
  "$wu=@()",
  "try { $s=New-Object -ComObject Microsoft.Update.Session; $h=$s.CreateUpdateSearcher().QueryHistory(0,60); foreach($e in $h){ if($e.Title -match 'KB\\d{6,9}'){ $wu += [string]$e.Title } } } catch {}",
  "ConvertTo-Json -InputObject ([pscustomobject]@{ gpus=$g; wuTitles=$wu }) -Depth 3 -Compress"
].join('; ');

const NON_OS_KB_RE = /\.net\b|defender|intelligence|malicious|mal-intencionado|malveillant|malintencionado|servicing stack|pilha de manuten|silverlight|office|edge|webview/i;

function execFileSafe(bin, args, timeoutMs = 4500) {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      { windowsHide: true, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout) => {
        if (err && err.killed) return resolve('');
        const out = String(stdout || '').trim();
        if (err && !out) return resolve('');
        resolve(out);
      }
    );
  });
}

function winSystemBin(exeName) {
  if (process.platform !== 'win32') return exeName;
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  return path.join(sysRoot, 'System32', exeName);
}

function winPowerShellBin() {
  if (process.platform !== 'win32') return 'powershell.exe';
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  return path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

function parseRegQueryBlocks(rawText) {
  const blocks = [];
  let current = null;
  const lines = String(rawText || '').split(/\r?\n/);
  for (const line of lines) {
    if (!line.trim()) continue;
    if (/^HKEY_/i.test(line)) {
      current = { keyPath: line.trim(), values: {} };
      blocks.push(current);
      continue;
    }
    if (!current) continue;
    const m = line.match(/^\s+(.+?)\s{2,}(REG_[A-Z0-9_]+)(?:\s{2,}(.*))?$/);
    if (!m) continue;
    const name = m[1].trim();
    const regType = m[2].trim().toUpperCase();
    const rawVal = String(m[3] || '').trim();
    if (regType === 'REG_DWORD' || regType === 'REG_QWORD') {
      const parsed = /^0x/i.test(rawVal) ? parseInt(rawVal, 16) : parseInt(rawVal, 10);
      current.values[name] = Number.isFinite(parsed) ? String(parsed) : rawVal;
    } else {
      current.values[name] = rawVal;
    }
  }
  return blocks;
}

function parseCbsHotfixes(rawCbsOut) {
  const seen = new Set();
  const matches = String(rawCbsOut || '').match(/KB\d{6,9}/gi) || [];
  for (let i = matches.length - 1; i >= 0; i -= 1) {
    seen.add(matches[i].toUpperCase());
    if (seen.size >= 40) break;
  }
  return Array.from(seen);
}

function resolveLocalActiveWindowsKb({ currentBuild, ubr, osBuild, regCbsOut, regRollupOut, wuTitles, explicitHotfixes }) {
  const cbsLines = String(regCbsOut || '').split(/\r?\n/);
  const pkgKbCandidates = [];

  // 1. Parse CBS Package_for_KB...~~<build>.<ubr>.<rev1>.<rev2>
  for (const line of cbsLines) {
    const m = line.match(/Package_(?:\d+_)?for_(KB\d{6,9})~[^~\r\n]*~[^~\r\n]*~[^~\r\n]*~(\d+)\.(\d+)\.(\d+)\.(\d+)/i);
    if (!m) continue;
    const kb = m[1].toUpperCase();
    const pkgBuild = m[2];
    const pkgUbr = Number(m[3] || 0);
    const revA = Number(m[4] || 0);
    const revB = Number(m[5] || 0);
    if (currentBuild && pkgBuild === String(currentBuild) && String(ubr) !== '' && pkgUbr === Number(ubr)) {
      return kb;
    }
    pkgKbCandidates.push({ kb, pkgBuild, pkgUbr, revA, revB });
  }

  // 2. Parse CBS Package_for_RollupFix values (InstallLocation / InstallName contain KBxxxxxxx)
  const rollupBlocks = parseRegQueryBlocks(regRollupOut || '');
  if (rollupBlocks.length) {
    let bestRollupKb = null;
    let bestRollupUbr = -1;
    for (const blk of rollupBlocks) {
      const verMatch = blk.keyPath.match(/~~(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
      const blkBuild = verMatch ? verMatch[1] : '';
      const blkUbr = verMatch ? Number(verMatch[2] || 0) : 0;
      const joinedVals = Object.values(blk.values).join(' ');
      const kbMatch = joinedVals.match(/\b(KB\d{6,9})\b/i);
      if (!kbMatch) continue;
      const kb = kbMatch[1].toUpperCase();
      if (currentBuild && blkBuild === String(currentBuild) && String(ubr) !== '' && blkUbr === Number(ubr)) {
        return kb;
      }
      if ((!currentBuild || blkBuild === String(currentBuild)) && blkUbr >= bestRollupUbr) {
        bestRollupUbr = blkUbr;
        bestRollupKb = kb;
      }
    }
    if (bestRollupKb) return bestRollupKb;
  }

  // 3. Windows Update History COM titles (newest first)
  const titles = Array.isArray(wuTitles) ? wuTitles : [];
  if (osBuild) {
    for (const title of titles) {
      if (String(title).includes(osBuild)) {
        const m = String(title).match(/\b(KB\d{6,9})\b/i);
        if (m) return m[1].toUpperCase();
      }
    }
  }
  for (const title of titles) {
    const s = String(title || '');
    if (NON_OS_KB_RE.test(s)) continue;
    if (/windows/i.test(s)) {
      const m = s.match(/\b(KB\d{6,9})\b/i);
      if (m) return m[1].toUpperCase();
    }
  }

  // 4. Highest OS-build CBS Package_for_KB matching currentBuild (excludes .NET 10.0.x / 4.8.x KBs)
  const osMatchedPkgs = pkgKbCandidates
    .filter((c) => currentBuild && c.pkgBuild === String(currentBuild))
    .sort((a, b) => (b.pkgUbr - a.pkgUbr) || (b.revA - a.revA) || (b.revB - a.revB));
  if (osMatchedPkgs.length) {
    return osMatchedPkgs[0].kb;
  }

  // 5. Explicit hotfixes fallback
  if (Array.isArray(explicitHotfixes) && explicitHotfixes.length) {
    const clean = String(explicitHotfixes[0] || '').trim().toUpperCase();
    if (/^KB\d{6,9}$/.test(clean)) return clean;
  }
  return null;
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

function toArray(val) {
  if (Array.isArray(val)) return val;
  if (val && typeof val === 'object') return [val];
  return [];
}

function normalizeWindowsProductName(rawName, kernelOsVersion, buildMajor) {
  const kernelStr = String(kernelOsVersion || '').trim();
  const regStr = String(rawName || '').trim();
  if (buildMajor >= 22000) {
    if (/Windows\s*11/i.test(kernelStr)) return kernelStr;
    if (/Windows\s*10/i.test(regStr)) return regStr.replace(/Windows\s*10/i, 'Windows 11');
    return regStr || kernelStr || 'Windows 11';
  }
  if (buildMajor >= 10240) {
    if (/Windows\s*10/i.test(kernelStr)) return kernelStr;
    return regStr || kernelStr || 'Windows 10';
  }
  return regStr || kernelStr || 'Windows';
}

function parseProbePayload(rawPayload, nvidiaSmiOut = '', envMeta = {}) {
  const platform = envMeta.platform || process.platform;
  const osRelease = String(envMeta.osRelease !== undefined ? envMeta.osRelease : (platform === 'win32' ? os.release() : '')).trim();
  const osVersion = String(envMeta.osVersion !== undefined ? envMeta.osVersion : (platform === 'win32' ? (typeof os.version === 'function' ? os.version() : '') : '')).trim();

  const empty = {
    nvidia: { detected: false, version: null, rawWddm: null, name: null },
    amd: { detected: false, version: null, rawWddm: null, name: null },
    intel: { detected: false, version: null, rawWddm: null, name: null },
    windows: {
      detected: false,
      version: null,
      activeKb: null,
      osBuild: null,
      buildMajor: 0,
      editionShort: null,
      displayVersion: null,
      productName: null,
      hotfixes: []
    }
  };

  let data = rawPayload;
  if (typeof rawPayload === 'string') {
    try {
      data = rawPayload ? JSON.parse(rawPayload) : null;
    } catch (_) {
      data = null;
    }
  }

  let gpus = toArray(data?.gpus);
  let wuTitles = toArray(data?.wuTitles).map((x) => String(x || ''));
  let regDisplay = toArray(data?.regDisplay);
  let amdCnVersion = String(data?.amdCnVersion || '').trim();
  let winObj = data?.win && typeof data.win === 'object' ? { ...data.win } : {};

  // Enrich from native reg.exe outputs
  const regNtBlocks = parseRegQueryBlocks(data?.regNtOut || envMeta.regNtOut || '');
  if (regNtBlocks.length) {
    const ntVals = regNtBlocks[0].values;
    winObj = {
      productName: winObj.productName || ntVals.ProductName || '',
      displayVersion: winObj.displayVersion || ntVals.DisplayVersion || ntVals.ReleaseId || '',
      currentBuild: winObj.currentBuild || ntVals.CurrentBuild || ntVals.CurrentBuildNumber || '',
      ubr: winObj.ubr !== undefined && winObj.ubr !== '' ? winObj.ubr : (ntVals.UBR !== undefined ? ntVals.UBR : ''),
      hotfixes: winObj.hotfixes || []
    };
  }

  const rawCbsText = data?.regCbsOut || envMeta.regCbsOut || '';
  const rawRollupText = data?.regRollupOut || envMeta.regRollupOut || '';
  const cbsHotfixes = parseCbsHotfixes(`${rawCbsText}\n${rawRollupText}`);
  if (cbsHotfixes.length) {
    const merged = new Set([...(Array.isArray(winObj.hotfixes) ? winObj.hotfixes : []), ...cbsHotfixes]);
    winObj.hotfixes = Array.from(merged);
  }

  const regDispBlocks = parseRegQueryBlocks(data?.regDisplayOut || envMeta.regDisplayOut || '');
  for (const blk of regDispBlocks) {
    if (!/\\\d{4}$/.test(blk.keyPath)) continue;
    const v = blk.values;
    if (v.DriverDesc || v.ProviderName || v.DriverVersion) {
      regDisplay.push({
        desc: v.DriverDesc || '',
        provider: v.ProviderName || '',
        driverVersion: v.DriverVersion || '',
        radeonVersion: v.RadeonSoftwareVersion || '',
        catalystVersion: v.Catalyst_Version || '',
        releaseVersion: v.ReleaseVersion || ''
      });
    }
  }

  const regAmdCnBlocks = parseRegQueryBlocks(data?.regAmdCnOut || envMeta.regAmdCnOut || '');
  if (!amdCnVersion && regAmdCnBlocks.length && regAmdCnBlocks[0].values.RadeonSoftwareVersion) {
    amdCnVersion = regAmdCnBlocks[0].values.RadeonSoftwareVersion;
  }

  if (data?.psGpuOut || envMeta.psGpuOut) {
    try {
      const parsedPs = JSON.parse(data?.psGpuOut || envMeta.psGpuOut);
      if (Array.isArray(parsedPs)) {
        if (parsedPs.length) gpus = parsedPs;
      } else if (parsedPs && typeof parsedPs === 'object') {
        const gpuArr = toArray(parsedPs.gpus);
        if (gpuArr.length) gpus = gpuArr;
        if (Array.isArray(parsedPs.wuTitles) && parsedPs.wuTitles.length) {
          wuTitles = parsedPs.wuTitles.map((x) => String(x || ''));
        } else if (typeof parsedPs.wuTitles === 'string' && parsedPs.wuTitles) {
          wuTitles = [parsedPs.wuTitles];
        }
      }
    } catch (_) {
      // Optional PowerShell JSON parse fallback
    }
  }

  const hasCimGpus = gpus.length > 0;

  // NVIDIA
  const smi = parseNvidiaSmiOutput(nvidiaSmiOut);
  const nvGpu = gpus.find((g) => /nvidia/i.test(`${g?.Name || ''} ${g?.AdapterCompatibility || ''}`));
  const nvReg = regDisplay.find((r) => /nvidia/i.test(`${r?.desc || ''} ${r?.provider || ''}`));
  if (smi || nvGpu || (!hasCimGpus && nvReg)) {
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
  if (amdGpu || (!hasCimGpus && amdRegs.length)) {
    const rawWddm = amdGpu?.DriverVersion || amdRegs[0]?.driverVersion || null;
    const adrenalinVer = parseAmdAdrenalinVersion(amdRegs, amdCnVersion, rawWddm);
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
  if (intelGpu || (!hasCimGpus && intelReg)) {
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
  let currentBuild = String(winObj.currentBuild || '').trim();
  if (!currentBuild && platform === 'win32' && osRelease) {
    const relParts = osRelease.split('.');
    if (relParts.length >= 3 && /^\d+$/.test(relParts[2])) {
      currentBuild = relParts[2];
    }
  }

  if (currentBuild || platform === 'win32') {
    const buildMajor = Number(String(currentBuild || '').match(/^\d+/)?.[0] || 0);
    const editionShort = buildMajor >= 22000 ? 'Win 11' : (buildMajor >= 10240 ? 'Win 10' : 'Windows');
    const ubrStr = winObj.ubr !== undefined && winObj.ubr !== null ? String(winObj.ubr).trim() : '';
    const osBuild = currentBuild
      ? (ubrStr !== '' ? `${currentBuild}.${ubrStr}` : currentBuild)
      : (osRelease || null);
    const displayVersion = String(winObj.displayVersion || '').trim() || null;
    const productName = normalizeWindowsProductName(winObj.productName, osVersion, buildMajor);
    const hotfixes = (Array.isArray(winObj.hotfixes) ? winObj.hotfixes : [])
      .map((h) => String(h || '').trim().toUpperCase())
      .filter((h) => /^KB\d{5,9}$/.test(h));

    const activeKb = resolveLocalActiveWindowsKb({
      currentBuild,
      ubr: ubrStr,
      osBuild,
      regCbsOut: rawCbsText,
      regRollupOut: rawRollupText,
      wuTitles: [...wuTitles, ...(Array.isArray(winObj.wuTitles) ? winObj.wuTitles : [])],
      explicitHotfixes: hotfixes
    });

    if (activeKb && !hotfixes.includes(activeKb)) {
      hotfixes.unshift(activeKb);
    }

    const labelParts = [editionShort];
    if (displayVersion) labelParts.push(displayVersion);
    const baseLabel = labelParts.join(' ');
    const fallbackVer = osBuild ? `${baseLabel} (${osBuild})` : baseLabel;

    empty.windows = {
      detected: true,
      version: activeKb || fallbackVer,
      activeKb: activeKb || null,
      osBuild,
      buildMajor,
      editionShort,
      displayVersion,
      productName,
      hotfixes
    };
  }

  return {
    supported: platform === 'win32' || Boolean(smi || gpus.length || empty.windows.detected),
    platform,
    scannedAt: Date.now(),
    vendors: empty
  };
}

async function runNvidiaSmi() {
  const args = ['--query-gpu=name,driver_version', '--format=csv,noheader,nounits'];
  const primary = await execFileSafe('nvidia-smi', args, 3000);
  if (primary) return primary;
  if (process.platform === 'win32') {
    const candidates = [
      winSystemBin('nvidia-smi.exe'),
      path.join(process.env.ProgramFiles || 'C:\\Program Files', 'NVIDIA Corporation', 'NVSMI', 'nvidia-smi.exe')
    ];
    for (const bin of candidates) {
      const out = await execFileSafe(bin, args, 3000);
      if (out) return out;
    }
  }
  return '';
}

async function queryRegSafe(args, timeoutMs = 2500) {
  const sysReg = winSystemBin('reg.exe');
  const out = await execFileSafe(sysReg, args, timeoutMs);
  if (out) return out;
  return execFileSafe('reg.exe', args, timeoutMs);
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
        const result = parseProbePayload(null, smiOnly, { platform: process.platform });
        cachedProbe = result;
        cachedAt = Date.now();
        return result;
      }

      const psBin = winPowerShellBin();
      const [regNtOut, regCbsOut, regRollupOut, regDisplayOut, regAmdCnOut, smiOut, psGpuOut] = await Promise.all([
        queryRegSafe(['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/reg:64'], 2500),
        queryRegSafe(['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages', '/f', 'KB', '/k', '/reg:64'], 3500),
        queryRegSafe(['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages', '/f', 'Package_for_RollupFix', '/s', '/t', 'REG_SZ', '/reg:64'], 3000),
        queryRegSafe(['query', 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}', '/s', '/t', 'REG_SZ'], 3000),
        queryRegSafe(['query', 'HKLM\\SOFTWARE\\AMD\\CN', '/v', 'RadeonSoftwareVersion', '/reg:64'], 2000),
        runNvidiaSmi(),
        execFileSafe(psBin, ['-NoProfile', '-NonInteractive', '-NoLogo', '-Command', FAST_GPU_AND_WU_PS1], 5000)
          .then((res) => res || execFileSafe('powershell.exe', ['-NoProfile', '-NonInteractive', '-NoLogo', '-Command', FAST_GPU_AND_WU_PS1], 3500))
      ]);

      const result = parseProbePayload(
        { regNtOut, regCbsOut, regRollupOut, regDisplayOut, regAmdCnOut, psGpuOut },
        smiOut,
        { platform: process.platform, osRelease: os.release(), osVersion: typeof os.version === 'function' ? os.version() : '' }
      );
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
  parseCbsHotfixes,
  parseIntelGraphicsVersion,
  parseNvidiaSmiOutput,
  parseProbePayload,
  parseRegQueryBlocks,
  probeInstalledSystem,
  resolveLocalActiveWindowsKb
};
