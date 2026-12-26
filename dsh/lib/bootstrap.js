import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_RELEASE_REPO = 'wuguoqiang0820/wgq-frp';
const MAX_BINARY_BYTES = 128 * 1024 * 1024;

export function mapGoOS(platform = process.platform) {
  if (platform === 'win32') return 'windows';
  if (platform === 'darwin') return 'darwin';
  return 'linux';
}

export function mapGoArch(arch = process.arch) {
  if (arch === 'x64') return 'amd64';
  if (arch === 'arm64') return 'arm64';
  if (arch === 'ia32') return '386';
  return arch;
}

export function expectedAssetName(platform = process.platform, arch = process.arch) {
  const goos = mapGoOS(platform);
  const goarch = mapGoArch(arch);
  const ext = platform === 'win32' ? '.exe' : '';
  return `frpdeck-${goos}-${goarch}${ext}`;
}

export function managedBinaryPath(dataDir, platform = process.platform) {
  const ext = platform === 'win32' ? '.exe' : '';
  return path.join(dataDir, 'bin', `frpdeck${ext}`);
}

function execFileAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { encoding: 'utf8', ...opts }, (err, stdout, stderr) => {
      if (err) {
        const msg = String(stderr || stdout || err.message || err).trim();
        reject(new Error(msg || `${cmd} exited with error`));
        return;
      }
      resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

export function hasCommandOnPath(cmdName) {
  const isWin = process.platform === 'win32';
  const names = isWin ? [cmdName, `${cmdName}.exe`, `${cmdName}.cmd`] : [cmdName];
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const n of names) {
      const full = path.join(dir, n);
      try {
        if (fs.existsSync(full) && fs.statSync(full).isFile()) return true;
      } catch {}
    }
  }
  return false;
}

export function canBuildFromSource(pluginRoot) {
  try {
    return fs.existsSync(path.join(pluginRoot, 'cmd', 'frpdeck', 'main.go')) && hasCommandOnPath('go');
  } catch {
    return false;
  }
}

function applyMirror(url, mirror) {
  const m = String(mirror || '').trim();
  if (!m) return url;
  if (!/^https?:\/\//i.test(m)) return url;
  const clean = m.endsWith('/') ? m : `${m}/`;
  return `${clean}${url}`;
}

async function fetchJSON(url, timeoutMs = 15000) {
  const res = await fetch(url, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'dsh-frpdeck-plugin',
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    const txt = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status} (${url}): ${txt.slice(0, 160)}`);
  }
  return res.json();
}

async function fetchText(url, timeoutMs = 15000) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'dsh-frpdeck-plugin' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} (${url})`);
  return res.text();
}

async function downloadToFileWithSha256(url, destPath, timeoutMs = 120000) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'dsh-frpdeck-plugin' },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`下载失败 HTTP ${res.status} (${url})`);
  }
  const lenHeader = Number(res.headers.get('content-length') || 0);
  if (lenHeader > MAX_BINARY_BYTES) {
    throw new Error(`文件过大 (${lenHeader} bytes)`);
  }
  const hash = crypto.createHash('sha256');
  const out = fs.createWriteStream(destPath, { mode: 0o755 });
  let written = 0;

  try {
    if (!res.body) throw new Error('响应体为空');
    for await (const chunk of res.body) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      written += buf.length;
      if (written > MAX_BINARY_BYTES) {
        throw new Error(`下载体积超过上限 (${MAX_BINARY_BYTES} bytes)`);
      }
      hash.update(buf);
      if (!out.write(buf)) {
        await new Promise(resolve => out.once('drain', resolve));
      }
    }
    await new Promise((resolve, reject) => {
      out.end(err => (err ? reject(err) : resolve()));
    });
  } catch (err) {
    try { out.destroy(); } catch {}
    try { fs.unlinkSync(destPath); } catch {}
    throw err;
  }

  if (written === 0) {
    try { fs.unlinkSync(destPath); } catch {}
    throw new Error('下载得到空文件');
  }
  return { bytes: written, sha256: hash.digest('hex') };
}

export function parseSha256Sums(text) {
  const map = new Map();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (m) {
      const digest = m[1].toLowerCase();
      const name = path.posix.basename(m[2].trim().replace(/\\/g, '/'));
      map.set(name, digest);
    }
  }
  return map;
}

async function verifyExecutable(binPath, skipExecCheck = false) {
  if (process.platform !== 'win32') {
    fs.chmodSync(binPath, 0o755);
  }
  if (skipExecCheck) return;
  try {
    await execFileAsync(binPath, ['--help'], { timeout: 5000 });
  } catch (err) {
    throw new Error(`可执行文件校验失败: ${err.message}`);
  }
}

export async function downloadReleaseBinary(options) {
  const {
    dataDir,
    repo = process.env.FRPDECK_RELEASE_REPO || DEFAULT_RELEASE_REPO,
    apiBase = process.env.FRPDECK_RELEASE_API_BASE || 'https://api.github.com',
    version = '',
    mirror = '',
    platform = process.platform,
    arch = process.arch,
    skipExecCheck = false,
  } = options;

  const assetName = expectedAssetName(platform, arch);
  const tag = version ? (version.startsWith('v') ? version : `v${version}`) : '';
  const metaUrl = tag
    ? `${apiBase.replace(/\/+$/, '')}/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`
    : `${apiBase.replace(/\/+$/, '')}/repos/${repo}/releases/latest`;

  const release = await fetchJSON(metaUrl, 15000);
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const asset = assets.find(a => a && a.name === assetName);
  if (!asset || !asset.browser_download_url) {
    throw new Error(`Release ${release.tag_name || 'latest'} 中未找到适用于 ${platform}/${arch} 的产物 (${assetName})`);
  }

  const sumsAsset = assets.find(a => a && /^sha256sums(\.txt)?$/i.test(String(a.name || '')));
  let expectedDigest = '';
  if (sumsAsset && sumsAsset.browser_download_url) {
    const sumsText = await fetchText(applyMirror(sumsAsset.browser_download_url, mirror), 15000);
    const map = parseSha256Sums(sumsText);
    expectedDigest = map.get(assetName) || '';
    if (!expectedDigest) {
      throw new Error(`SHA256SUMS 中缺少 ${assetName} 的校验值`);
    }
  }

  const destPath = managedBinaryPath(dataDir, platform);
  fs.mkdirSync(path.dirname(destPath), { recursive: true, mode: 0o700 });
  const tmpPath = `${destPath}.${process.pid}.${Date.now()}.tmp`;

  try {
    const dlUrl = applyMirror(asset.browser_download_url, mirror);
    const { bytes, sha256 } = await downloadToFileWithSha256(dlUrl, tmpPath, 120000);
    if (expectedDigest && sha256 !== expectedDigest) {
      throw new Error(`SHA256 校验失败: 期望 ${expectedDigest.slice(0, 16)}…, 实际 ${sha256.slice(0, 16)}…`);
    }
    await verifyExecutable(tmpPath, skipExecCheck);
    fs.renameSync(tmpPath, destPath);
    return {
      method: 'release',
      version: release.tag_name || tag || 'latest',
      asset: assetName,
      binary: destPath,
      bytes,
      sha256,
      verifiedSha256: Boolean(expectedDigest),
    };
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

export async function buildLocalBinary(options) {
  const {
    pluginRoot,
    dataDir,
    platform = process.platform,
    skipExecCheck = false,
  } = options;

  if (!canBuildFromSource(pluginRoot)) {
    throw new Error('当前环境缺少 Go 工具链或源码目录 (cmd/frpdeck)，无法本地编译');
  }

  const destPath = managedBinaryPath(dataDir, platform);
  fs.mkdirSync(path.dirname(destPath), { recursive: true, mode: 0o700 });
  const tmpPath = `${destPath}.${process.pid}.${Date.now()}.tmp`;

  try {
    await execFileAsync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', tmpPath, './cmd/frpdeck'], {
      cwd: pluginRoot,
      env: { ...process.env, CGO_ENABLED: '0' },
      timeout: 180000,
    });
    await verifyExecutable(tmpPath, skipExecCheck);
    const stat = fs.statSync(tmpPath);
    const hash = crypto.createHash('sha256').update(fs.readFileSync(tmpPath)).digest('hex');
    fs.renameSync(tmpPath, destPath);
    return {
      method: 'build',
      version: 'local-source',
      asset: path.basename(destPath),
      binary: destPath,
      bytes: stat.size,
      sha256: hash,
      verifiedSha256: true,
    };
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

export async function bootstrapKernel(options) {
  const mode = options.mode || 'auto';
  if (mode === 'release') {
    return downloadReleaseBinary(options);
  }
  if (mode === 'build') {
    return buildLocalBinary(options);
  }
  // mode === 'auto': prefer prebuilt GitHub Release, fall back to local Go build if available.
  let releaseErr = null;
  try {
    return await downloadReleaseBinary(options);
  } catch (err) {
    releaseErr = err;
  }
  if (canBuildFromSource(options.pluginRoot)) {
    try {
      const built = await buildLocalBinary(options);
      return { ...built, fallbackReason: String(releaseErr?.message || releaseErr) };
    } catch (buildErr) {
      throw new Error(`Release 下载失败 (${releaseErr.message})；回退本地编译也失败 (${buildErr.message})`);
    }
  }
  throw new Error(`无法自动获取 frpdeck 内核：${releaseErr.message}（可手动放置 frpdeck 到 PATH / ~/.frpdeck/bin/frpdeck 或设置 FRPDECK_BIN）`);
}
