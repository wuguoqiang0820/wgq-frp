import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export const RESCUE_SHARD_NAMESPACE = 'frp-rescue';
export const RESCUE_CLIENT_PREFIX = '__rescue_';
const RESCUE_SEAL_KEY_FILE = '.rescue-seal-key';
const RESCUE_STORE_FILE = 'rescue-profiles.enc.json';
const RESCUE_SYNC_META_FILE = 'rescue-sync-meta.json';
const RESCUE_SESSIONS_FILE = 'rescue-sessions.json';
const LOCAL_SEAL_AAD = Buffer.from('wgq-frp-rescue-local-v1', 'utf8');
const MAX_LOCAL_TOML_BYTES = 256 * 1024;
const AUTH_CONSUMER_ID = 'dsh-frpdeck';

export function isRescueClientName(name) {
  return typeof name === 'string' && name.startsWith(RESCUE_CLIENT_PREFIX);
}

export function generateRescueSecretKey() {
  return crypto.randomBytes(32).toString('base64url');
}

export function secretFingerprintHint(secret) {
  const s = String(secret || '');
  if (!s) return '';
  const digest = crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 8);
  return `${s.length} 字符 · sha256:${digest}`;
}

function createRescueError(code, message, statusCode = 400) {
  const err = new Error(message);
  err.code = code;
  err.statusCode = statusCode;
  return err;
}

function sanitizeLine(val, maxLen = 200) {
  return String(val ?? '').replace(/[\r\n\0]/g, '').trim().slice(0, maxLen);
}

function sanitizeSecret(val, maxLen = 4096) {
  const s = String(val ?? '');
  if (s.includes('\0')) {
    throw createRescueError('RESCUE_INVALID_INPUT', '机密字段包含非法空字节', 400);
  }
  return s.replace(/[\r\n]/g, '').trim().slice(0, maxLen);
}

function normalizePort(raw, fallback = 0, { allowZero = false } = {}) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (allowZero && n === 0) return 0;
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw createRescueError('RESCUE_INVALID_INPUT', `端口必须在 1–65535 之间: ${raw}`, 400);
  }
  return n;
}

function normalizeTtlMinutes(raw, fallback = 30) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 1440) {
    throw createRescueError('RESCUE_INVALID_INPUT', '自动关闭租期需为 0–1440 分钟之间的整数（0 表示仅手动关闭）', 400);
  }
  return n;
}

function expandHomePath(rawPath, homeDir = os.homedir()) {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  if (s === '~') return homeDir;
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(homeDir, s.slice(2));
  }
  return s;
}

function atomicWriteFile(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, content, { encoding: 'utf8', mode });
  fs.renameSync(tmp, filePath);
}

function atomicWriteJson(filePath, obj, mode = 0o600) {
  atomicWriteFile(filePath, `${JSON.stringify(obj, null, 2)}\n`, mode);
}

function defaultStoreData() {
  return {
    schemaVersion: 1,
    revision: 0,
    updatedAt: new Date().toISOString(),
    profiles: [],
    deletedIds: {},
  };
}

function normalizeTombstones(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (!k || typeof v !== 'string') continue;
    out[String(k).slice(0, 64)] = v.slice(0, 64);
    count += 1;
    if (count >= 500) break;
  }
  return out;
}

function normalizeStoreData(raw) {
  const base = defaultStoreData();
  if (!raw || typeof raw !== 'object') return base;
  const profiles = Array.isArray(raw.profiles)
    ? raw.profiles.filter(p => p && typeof p === 'object' && p.id && p.serverAddr && p.serverName)
    : [];
  const rev = Number(raw.revision);
  return {
    schemaVersion: 1,
    revision: Number.isInteger(rev) && rev >= 0 ? rev : 0,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : base.updatedAt,
    profiles,
    deletedIds: normalizeTombstones(raw.deletedIds),
  };
}

function toTs(iso) {
  const t = Date.parse(String(iso || ''));
  return Number.isFinite(t) ? t : 0;
}

/**
 * Deterministic item-level merge between local and remote decrypted rescue shards.
 */
export function mergeRescueData(localRaw, remoteRaw) {
  const localData = normalizeStoreData(localRaw);
  const remoteData = normalizeStoreData(remoteRaw);

  const deletedIds = { ...localData.deletedIds };
  for (const [id, ts] of Object.entries(remoteData.deletedIds)) {
    if (!deletedIds[id] || toTs(ts) > toTs(deletedIds[id])) {
      deletedIds[id] = ts;
    }
  }

  const byId = new Map();
  for (const list of [localData.profiles, remoteData.profiles]) {
    for (const item of list) {
      if (!item || !item.id) continue;
      const prev = byId.get(item.id);
      if (!prev || toTs(item.updatedAt) >= toTs(prev.updatedAt)) {
        byId.set(item.id, { ...item });
      }
    }
  }

  const profiles = [];
  for (const [id, item] of byId.entries()) {
    const delTs = deletedIds[id];
    if (delTs && toTs(delTs) >= toTs(item.updatedAt)) {
      continue;
    }
    profiles.push(item);
  }

  profiles.sort((a, b) => toTs(b.updatedAt) - toTs(a.updatedAt));
  const nextRev = Math.max(localData.revision, remoteData.revision) + 1;
  return {
    schemaVersion: 1,
    revision: nextRev,
    updatedAt: new Date().toISOString(),
    profiles,
    deletedIds,
  };
}

export function buildRescueProfile(input = {}, existing = null) {
  const now = new Date().toISOString();
  const serverAddr = input.serverAddr !== undefined
    ? sanitizeLine(input.serverAddr, 253)
    : (existing?.serverAddr || '');
  if (!serverAddr) {
    throw createRescueError('RESCUE_INVALID_INPUT', '请填写 FRP 服务端地址 (serverAddr)', 400);
  }
  const serverPort = input.serverPort !== undefined
    ? normalizePort(input.serverPort, 7000)
    : (existing?.serverPort || 7000);
  const serverName = input.serverName !== undefined
    ? sanitizeLine(input.serverName, 128)
    : (existing?.serverName || '');
  if (!serverName) {
    throw createRescueError('RESCUE_INVALID_INPUT', '请填写 STCP 隧道名称 (serverName)', 400);
  }

  const resolveSecretField = (field, clearField) => {
    if (input[clearField] === true) return '';
    if (input[field] !== undefined && String(input[field]).trim() !== '') {
      return sanitizeSecret(input[field]);
    }
    return existing?.[field] || '';
  };

  const authToken = resolveSecretField('authToken', 'clearAuthToken');
  let secretKey = resolveSecretField('secretKey', 'clearSecretKey');
  if (input.generateSecretKey === true || input.rotateSecretKey === true) {
    secretKey = generateRescueSecretKey();
  }
  if (!secretKey) {
    throw createRescueError('RESCUE_INVALID_INPUT', 'STCP 访问密钥 (secretKey) 不能为空', 400);
  }

  const targetHostname = input.targetHostname !== undefined
    ? sanitizeLine(input.targetHostname, 128)
    : (existing?.targetHostname || '');
  const sshUser = input.sshUser !== undefined
    ? (sanitizeLine(input.sshUser, 64) || 'root')
    : (existing?.sshUser || 'root');
  const sshPort = input.sshPort !== undefined
    ? normalizePort(input.sshPort, 22)
    : (existing?.sshPort || 22);
  const defaultBindPort = input.defaultBindPort !== undefined
    ? normalizePort(input.defaultBindPort, 22080, { allowZero: true })
    : (existing?.defaultBindPort ?? 22080);
  const ttlMinutes = input.ttlMinutes !== undefined
    ? normalizeTtlMinutes(input.ttlMinutes, 30)
    : (existing?.ttlMinutes ?? 30);
  const name = input.name !== undefined
    ? (sanitizeLine(input.name, 120) || `${targetHostname || serverName} (${serverName})`)
    : (existing?.name || `${targetHostname || serverName} (${serverName})`);

  return {
    id: existing?.id || `rsc_${crypto.randomBytes(6).toString('hex')}`,
    name,
    targetHostname,
    sshUser,
    sshPort,
    sshHostProfileId: input.sshHostProfileId !== undefined
      ? sanitizeLine(input.sshHostProfileId, 64)
      : (existing?.sshHostProfileId || ''),
    serverAddr,
    serverPort,
    tlsEnable: input.tlsEnable !== undefined ? Boolean(input.tlsEnable) : Boolean(existing?.tlsEnable),
    authToken,
    serverName,
    secretKey,
    defaultBindPort,
    ttlMinutes,
    note: input.note !== undefined ? sanitizeLine(input.note, 300) : (existing?.note || ''),
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
}

export function buildSshRescueCommand(profile, bindPort, bindAddr = '127.0.0.1') {
  const user = sanitizeLine(profile?.sshUser || 'root', 64) || 'root';
  const alias = sanitizeLine(profile?.targetHostname || profile?.serverName || '', 128).replace(/[^A-Za-z0-9._-]/g, '-');
  const parts = ['ssh', '-p', String(bindPort)];
  if (alias) {
    parts.push('-o', `HostKeyAlias=${alias}`);
  }
  parts.push(`${user}@${bindAddr || '127.0.0.1'}`);
  return parts.join(' ');
}

/**
 * Redacted summary for UI. NEVER contains authToken or secretKey plaintext.
 */
export function toRescueProfileSummary(profile, activeSession = null) {
  const now = Date.now();
  let sessionView = null;
  if (activeSession) {
    const expiresMs = activeSession.expiresAt ? Date.parse(activeSession.expiresAt) : 0;
    const remainingSeconds = expiresMs > 0 ? Math.max(0, Math.round((expiresMs - now) / 1000)) : null;
    sessionView = {
      running: true,
      clientId: activeSession.clientId || '',
      bindAddr: activeSession.bindAddr || '127.0.0.1',
      bindPort: Number(activeSession.bindPort) || 0,
      startedAt: activeSession.startedAt || null,
      expiresAt: activeSession.expiresAt || null,
      ttlMinutes: Number(activeSession.ttlMinutes || 0),
      remainingSeconds,
      portListening: Boolean(activeSession.portListening),
      sshBanner: activeSession.sshBanner || '',
      sshCommand: activeSession.sshCommand || buildSshRescueCommand(profile, activeSession.bindPort, activeSession.bindAddr),
    };
  }
  return {
    id: profile.id,
    name: profile.name,
    targetHostname: profile.targetHostname || '',
    sshUser: profile.sshUser || 'root',
    sshPort: Number(profile.sshPort) || 22,
    sshHostProfileId: profile.sshHostProfileId || '',
    serverAddr: profile.serverAddr,
    serverPort: Number(profile.serverPort) || 7000,
    tlsEnable: Boolean(profile.tlsEnable),
    serverName: profile.serverName,
    defaultBindPort: Number(profile.defaultBindPort ?? 22080),
    ttlMinutes: Number(profile.ttlMinutes ?? 30),
    note: profile.note || '',
    hasAuthToken: Boolean(profile.authToken),
    authTokenHint: secretFingerprintHint(profile.authToken),
    hasSecretKey: Boolean(profile.secretKey),
    secretKeyHint: secretFingerprintHint(profile.secretKey),
    createdAt: profile.createdAt || null,
    updatedAt: profile.updatedAt || null,
    activeSession: sessionView,
  };
}

function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === '\'') inSingle = false;
      continue;
    }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '\'') { inSingle = true; continue; }
    if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function parseTomlScalar(rawVal) {
  const s = String(rawVal || '').trim();
  if (!s) return '';
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.startsWith('\'') && s.endsWith('\'') && s.length >= 2) {
    return s.slice(1, -1);
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  return s;
}

/**
 * Lightweight, dependency-free parser for modern `frpc.toml` extracting server info and STCP proxies.
 */
export function parseFrpcTomlStcp(rawText) {
  const root = {
    serverAddr: '',
    serverPort: 7000,
    authToken: '',
    tlsEnable: false,
    user: '',
  };
  const proxies = [];
  let sectionKind = 'root';
  let sectionName = '';
  let currentProxy = null;

  const flushProxy = () => {
    if (currentProxy && currentProxy.name) {
      proxies.push(currentProxy);
    }
    currentProxy = null;
  };

  for (const rawLine of String(rawText || '').split(/\r?\n/)) {
    const clean = stripTomlComment(rawLine).trim();
    if (!clean) continue;

    if (clean.startsWith('[[') && clean.endsWith(']]')) {
      flushProxy();
      const name = clean.slice(2, -2).trim().toLowerCase();
      sectionName = name;
      if (name === 'proxies') {
        sectionKind = 'proxy';
        currentProxy = {
          name: '',
          type: '',
          localIP: '127.0.0.1',
          localPort: 22,
          secretKey: '',
        };
      } else {
        sectionKind = 'array-other';
      }
      continue;
    }

    if (clean.startsWith('[') && clean.endsWith(']')) {
      flushProxy();
      sectionKind = 'table';
      sectionName = clean.slice(1, -1).trim().toLowerCase();
      continue;
    }

    const eqIdx = clean.indexOf('=');
    if (eqIdx <= 0) continue;
    const rawKey = clean.slice(0, eqIdx).trim();
    const val = parseTomlScalar(clean.slice(eqIdx + 1));

    if (sectionKind === 'proxy' && currentProxy) {
      const k = rawKey.toLowerCase();
      if (k === 'name') currentProxy.name = String(val || '').trim();
      else if (k === 'type') currentProxy.type = String(val || '').trim().toLowerCase();
      else if (k === 'localip') currentProxy.localIP = String(val || '').trim() || '127.0.0.1';
      else if (k === 'localport') currentProxy.localPort = Number(val) || 22;
      else if (k === 'secretkey') currentProxy.secretKey = String(val || '').trim();
      continue;
    }

    const fullKey = sectionKind === 'table' && sectionName
      ? `${sectionName}.${rawKey}`.toLowerCase()
      : rawKey.toLowerCase();

    if (fullKey === 'serveraddr') root.serverAddr = String(val || '').trim();
    else if (fullKey === 'serverport') root.serverPort = Number(val) || 7000;
    else if (fullKey === 'user') root.user = String(val || '').trim();
    else if (fullKey === 'auth.token' || fullKey === 'token') root.authToken = String(val || '').trim();
    else if (fullKey === 'transport.tls.enable') root.tlsEnable = Boolean(val);
  }
  flushProxy();

  const stcpProxies = proxies.filter(p => p.type === 'stcp');
  return {
    ...root,
    stcpProxies,
    totalProxies: proxies.length,
  };
}

function readViaSudoStdin(filePath, sudoPassword) {
  return new Promise((resolve, reject) => {
    const args = sudoPassword ? ['-S', '-p', '', 'cat', '--', filePath] : ['-n', 'cat', '--', filePath];
    const child = spawn('sudo', args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    let total = 0;
    let settled = false;

    const finish = (e, text) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (e) reject(e);
      else resolve(text);
    };

    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      finish(createRescueError('RESCUE_SUDO_TIMEOUT', 'sudo 读取文件超时', 504));
    }, 8000);

    child.stdout.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_LOCAL_TOML_BYTES) {
        try { child.kill('SIGKILL'); } catch {}
        finish(createRescueError('RESCUE_FILE_TOO_LARGE', 'frpc.toml 文件超过 256 KiB 上限', 413));
        return;
      }
      out.push(chunk);
    });
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', e => finish(createRescueError('RESCUE_SUDO_ERROR', `无法调用 sudo: ${e.message}`, 500)));
    child.on('close', code => {
      if (code === 0) {
        finish(null, Buffer.concat(out).toString('utf8'));
      } else {
        const msg = Buffer.concat(err).toString('utf8').trim();
        finish(createRescueError(
          'RESCUE_SUDO_FAILED',
          sudoPassword
            ? `sudo 读取 ${filePath} 失败（请确认密码正确且文件存在）`
            : `文件 ${filePath} 仅 root 可读，请提供本机 Sudo 密码或直接粘贴配置内容${msg ? ` (${msg.slice(0, 100)})` : ''}`,
          403,
        ));
      }
    });

    if (sudoPassword) {
      child.stdin.write(`${sudoPassword}\n`);
    }
    child.stdin.end();
  });
}

export async function readLocalFrpcToml(rawPath, { sudoPassword = '', homeDir = os.homedir() } = {}) {
  const expanded = expandHomePath(rawPath, homeDir);
  if (!expanded || /[\r\n\0]/.test(expanded)) {
    throw createRescueError('RESCUE_INVALID_INPUT', '请提供有效的本地 frpc.toml 路径', 400);
  }
  const absPath = path.resolve(expanded);
  try {
    const st = fs.statSync(absPath);
    if (!st.isFile()) {
      throw createRescueError('RESCUE_INVALID_INPUT', `路径不是普通文件: ${absPath}`, 400);
    }
    if (st.size > MAX_LOCAL_TOML_BYTES) {
      throw createRescueError('RESCUE_FILE_TOO_LARGE', 'frpc.toml 文件超过 256 KiB 上限', 413);
    }
    return { path: absPath, content: fs.readFileSync(absPath, 'utf8') };
  } catch (err) {
    if (err.code === 'ENOENT') {
      throw createRescueError('RESCUE_NOT_FOUND', `文件不存在: ${absPath}`, 404);
    }
    if ((err.code === 'EACCES' || err.code === 'EPERM') && process.platform !== 'win32') {
      const ext = path.extname(absPath).toLowerCase();
      if (ext !== '.toml' && ext !== '.ini') {
        throw createRescueError('RESCUE_FORBIDDEN_SUDO_PATH', '安全策略仅允许通过 sudo 读取 .toml 或 .ini 配置文件', 403);
      }
      const content = await readViaSudoStdin(absPath, String(sudoPassword || ''));
      return { path: absPath, content };
    }
    throw err;
  }
}

export function renderOfflineVisitorToml(profile, bindPort) {
  const port = Number(bindPort) || Number(profile.defaultBindPort) || 22080;
  const lines = [
    '# FRPDeck STCP 应急访问器配置（敏感文件，请使用 0600 权限保存，用完及时删除）',
    `serverAddr = ${JSON.stringify(profile.serverAddr)}`,
    `serverPort = ${Number(profile.serverPort) || 7000}`,
    '',
  ];
  if (profile.authToken) {
    lines.push('[auth]', 'method = "token"', `token = ${JSON.stringify(profile.authToken)}`, '');
  }
  if (profile.tlsEnable) {
    lines.push('[transport.tls]', 'enable = true', '');
  }
  lines.push(
    '[[visitors]]',
    `name = ${JSON.stringify(`rescue-${profile.serverName}`)}`,
    'type = "stcp"',
    `serverName = ${JSON.stringify(profile.serverName)}`,
    `secretKey = ${JSON.stringify(profile.secretKey)}`,
    'bindAddr = "127.0.0.1"',
    `bindPort = ${port}`,
    '',
  );
  return lines.join('\n');
}

function allocateFreePort(bindAddr = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, bindAddr, () => {
      const addr = srv.address();
      const port = addr && typeof addr === 'object' ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function isPortFree(port, bindAddr = '127.0.0.1') {
  return new Promise(resolve => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', () => resolve(false));
    srv.listen(port, bindAddr, () => {
      srv.close(() => resolve(true));
    });
  });
}

function probeLocalTcpBanner(port, { host = '127.0.0.1', timeoutMs = 1500 } = {}) {
  return new Promise(resolve => {
    let settled = false;
    let connected = false;
    let banner = '';
    const sock = net.createConnection({ host, port });

    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolve(result);
    };

    const timer = setTimeout(() => {
      done({ connected, banner: banner.trim() });
    }, timeoutMs);

    sock.on('connect', () => {
      connected = true;
    });
    sock.on('data', chunk => {
      banner += chunk.toString('utf8');
      const idx = banner.indexOf('\n');
      if (idx >= 0 || banner.length >= 160) {
        done({ connected: true, banner: (idx >= 0 ? banner.slice(0, idx) : banner).trim() });
      }
    });
    sock.on('error', () => done({ connected: false, banner: '' }));
    sock.on('end', () => done({ connected, banner: banner.split(/\r?\n/)[0]?.trim() || '' }));
  });
}

async function waitForVisitorPort(port, { waitMs = 3500 } = {}) {
  const deadline = Date.now() + waitMs;
  let last = { connected: false, banner: '' };
  while (Date.now() < deadline) {
    last = await probeLocalTcpBanner(port, { timeoutMs: Math.min(900, Math.max(250, deadline - Date.now())) });
    if (last.connected) {
      return last;
    }
    await new Promise(r => setTimeout(r, 180));
  }
  return last;
}

/**
 * Manages STCP rescue profiles (locally AES-256-GCM sealed + encrypted cloud sync via wgqAuth)
 * and on-demand temporary STCP Visitor sessions via the local frpdeck daemon.
 */
export class RescueManager {
  constructor(options = {}) {
    this.dataDir = options.dataDir;
    this.getAuthService = typeof options.getAuthService === 'function' ? options.getAuthService : () => null;
    this.apiJSON = typeof options.apiJSON === 'function' ? options.apiJSON : null;
    this.homeDir = options.homeDir || os.homedir();
    this.probePortFn = options.probePortFn || waitForVisitorPort;

    this._timers = new Map();
    this._sessions = new Map(); // profileId -> session metadata
    this._knownRescueClientIds = new Set();
    this._reconciledOnce = false;
    this._startingPromises = new Map();
    this._syncQueue = Promise.resolve();
    this._loadPersistedSessions();
  }

  _sealKeyPath() {
    return path.join(this.dataDir, RESCUE_SEAL_KEY_FILE);
  }

  _storePath() {
    return path.join(this.dataDir, RESCUE_STORE_FILE);
  }

  _syncMetaPath() {
    return path.join(this.dataDir, RESCUE_SYNC_META_FILE);
  }

  _sessionsPath() {
    return path.join(this.dataDir, RESCUE_SESSIONS_FILE);
  }

  _getOrCreateSealKey() {
    const file = this._sealKeyPath();
    if (fs.existsSync(file)) {
      try {
        const buf = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64');
        if (buf.length === 32) return buf;
      } catch {}
    }
    const fresh = crypto.randomBytes(32);
    atomicWriteFile(file, `${fresh.toString('base64')}\n`, 0o600);
    return fresh;
  }

  _readStoreData() {
    const file = this._storePath();
    if (!fs.existsSync(file)) return defaultStoreData();
    try {
      const env = JSON.parse(fs.readFileSync(file, 'utf8'));
      const key = this._getOrCreateSealKey();
      const iv = Buffer.from(String(env.iv || ''), 'base64');
      const tag = Buffer.from(String(env.tag || ''), 'base64');
      const ct = Buffer.from(String(env.ciphertext || ''), 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(LOCAL_SEAL_AAD);
      decipher.setAuthTag(tag);
      const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      return normalizeStoreData(JSON.parse(plain));
    } catch {
      throw createRescueError('RESCUE_STORE_CORRUPT', '本地加密应急通道存储已损坏或无法解密', 500);
    }
  }

  _writeStoreData(data) {
    const norm = normalizeStoreData(data);
    const key = this._getOrCreateSealKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(LOCAL_SEAL_AAD);
    const ct = Buffer.concat([
      cipher.update(JSON.stringify(norm), 'utf8'),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    atomicWriteJson(this._storePath(), {
      format: 'wgq-frp-rescue-sealed',
      version: 1,
      cipher: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ct.toString('base64'),
      updatedAt: norm.updatedAt,
    }, 0o600);
    return norm;
  }

  _readSyncMeta() {
    const base = {
      remoteSha: '',
      remoteRevision: 0,
      lastSyncAt: null,
      lastSyncDirection: '',
      lastSyncOk: null,
      lastSyncError: '',
      lastCommitSha: '',
    };
    try {
      const parsed = JSON.parse(fs.readFileSync(this._syncMetaPath(), 'utf8'));
      if (parsed && typeof parsed === 'object') {
        return { ...base, ...parsed };
      }
    } catch {}
    return base;
  }

  _writeSyncMeta(patch = {}) {
    const next = { ...this._readSyncMeta(), ...patch };
    atomicWriteJson(this._syncMetaPath(), next, 0o600);
    return next;
  }

  _loadPersistedSessions() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this._sessionsPath(), 'utf8'));
      if (!parsed || typeof parsed !== 'object') return;
      for (const [profileId, sess] of Object.entries(parsed)) {
        if (!sess || typeof sess !== 'object' || !sess.clientId) continue;
        this._sessions.set(profileId, sess);
        this._knownRescueClientIds.add(sess.clientId);
        this._armSessionTimer(profileId, sess);
      }
    } catch {}
  }

  _persistSessions() {
    const out = {};
    for (const [profileId, sess] of this._sessions.entries()) {
      out[profileId] = {
        profileId,
        clientId: sess.clientId,
        clientName: sess.clientName,
        bindAddr: sess.bindAddr,
        bindPort: sess.bindPort,
        startedAt: sess.startedAt,
        expiresAt: sess.expiresAt,
        ttlMinutes: sess.ttlMinutes,
        portListening: Boolean(sess.portListening),
        sshBanner: sess.sshBanner || '',
        sshCommand: sess.sshCommand || '',
      };
    }
    try {
      atomicWriteJson(this._sessionsPath(), out, 0o600);
    } catch {}
  }

  _clearSessionTimer(profileId) {
    const t = this._timers.get(profileId);
    if (t) {
      clearTimeout(t);
      this._timers.delete(profileId);
    }
  }

  _armSessionTimer(profileId, sess) {
    this._clearSessionTimer(profileId);
    if (!sess?.expiresAt) return;
    const ms = Date.parse(sess.expiresAt) - Date.now();
    if (!Number.isFinite(ms)) return;
    const delay = Math.max(500, ms);
    const timer = setTimeout(() => {
      this._timers.delete(profileId);
      void this.stopSession(profileId, { reason: 'ttl-expired' }).catch(() => {});
    }, delay);
    if (typeof timer.unref === 'function') timer.unref();
    this._timers.set(profileId, timer);
  }

  rememberRescueClientIds(clients) {
    if (!Array.isArray(clients)) return;
    for (const c of clients) {
      if (c && isRescueClientName(c.name) && c.id) {
        this._knownRescueClientIds.add(String(c.id));
      }
    }
  }

  isManagedRescueClientId(clientIdOrName) {
    const ref = String(clientIdOrName || '').trim();
    if (!ref) return false;
    if (isRescueClientName(ref)) return true;
    if (this._knownRescueClientIds.has(ref)) return true;
    for (const sess of this._sessions.values()) {
      if (sess.clientId === ref || sess.clientName === ref) return true;
    }
    return false;
  }

  async ensureRescueClientGuard(clientIdOrName) {
    if (this.isManagedRescueClientId(clientIdOrName)) return true;
    if (!this._reconciledOnce && this.apiJSON) {
      await this.reconcileActiveSessions();
    }
    return this.isManagedRescueClientId(clientIdOrName);
  }

  getShardChannelStatus() {
    const auth = this.getAuthService();
    if (!auth || typeof auth.getShardChannelStatus !== 'function') {
      return {
        available: false,
        ready: false,
        unlocked: false,
        configured: false,
        repoPrivateVerified: false,
        repoUrl: '',
        branch: '',
        filePath: `dsh-${RESCUE_SHARD_NAMESPACE}.enc.json`,
      };
    }
    const ch = auth.getShardChannelStatus();
    return {
      available: true,
      ready: Boolean(ch?.ready),
      unlocked: Boolean(ch?.unlocked),
      configured: Boolean(ch?.configured),
      repoPrivateVerified: Boolean(ch?.repoPrivateVerified),
      repoUrl: ch?.repoUrl || '',
      branch: ch?.branch || '',
      githubLogin: ch?.githubLogin || '',
      filePath: `dsh-${RESCUE_SHARD_NAMESPACE}.enc.json`,
    };
  }

  async reconcileActiveSessions() {
    if (!this.apiJSON) return;
    let clients;
    try {
      clients = await this.apiJSON('GET', '/api/v1/clients');
    } catch {
      return;
    }
    if (!Array.isArray(clients)) return;
    this._reconciledOnce = true;
    this.rememberRescueClientIds(clients);
    const rescueByName = new Map();
    for (const c of clients) {
      if (c && isRescueClientName(c.name)) {
        rescueByName.set(c.name, c);
      }
    }

    let changed = false;
    const expiredIds = [];
    // Remove sessions whose backing client no longer exists or is stopped
    for (const [profileId, sess] of [...this._sessions.entries()]) {
      const backing = rescueByName.get(sess.clientName) || clients.find(c => c.id === sess.clientId);
      if (!backing || !backing.builtin?.running) {
        this._clearSessionTimer(profileId);
        this._sessions.delete(profileId);
        changed = true;
      } else if (sess.expiresAt && Date.parse(sess.expiresAt) <= Date.now()) {
        expiredIds.push(profileId);
      }
    }

    for (const expiredId of expiredIds) {
      await this.stopSession(expiredId, { reason: 'ttl-expired' }).catch(() => {});
    }

    // Re-discover running __rescue_<profileId> clients (e.g. after DSH reload)
    const storeData = this._readStoreData();
    const profileMap = new Map(storeData.profiles.map(p => [p.id, p]));
    const expiredSet = new Set(expiredIds);
    for (const [name, c] of rescueByName.entries()) {
      if (!c.builtin?.running) continue;
      const profileId = name.slice(RESCUE_CLIENT_PREFIX.length);
      if (expiredSet.has(profileId) || this._sessions.has(profileId)) continue;
      const v = Array.isArray(c.visitors) && c.visitors[0] ? c.visitors[0] : null;
      const bindPort = Number(v?.bindPort) || 0;
      const bindAddr = v?.bindAddr || '127.0.0.1';
      const prof = profileMap.get(profileId);
      const sess = {
        profileId,
        clientId: c.id,
        clientName: c.name,
        bindAddr,
        bindPort,
        startedAt: c.updatedAt || new Date().toISOString(),
        expiresAt: null,
        ttlMinutes: 0,
        portListening: true,
        sshBanner: '',
        sshCommand: prof ? buildSshRescueCommand(prof, bindPort, bindAddr) : `ssh -p ${bindPort} 127.0.0.1`,
      };
      this._sessions.set(profileId, sess);
      if (c.id) this._knownRescueClientIds.add(String(c.id));
      changed = true;
    }

    if (changed) this._persistSessions();
  }

  async getStatus({ reconcile = true } = {}) {
    if (reconcile) {
      await this.reconcileActiveSessions();
    }
    const data = this._readStoreData();
    const profiles = data.profiles.map(p => toRescueProfileSummary(p, this._sessions.get(p.id) || null));
    const activeSessions = profiles.filter(p => p.activeSession?.running).map(p => ({
      profileId: p.id,
      profileName: p.name,
      targetHostname: p.targetHostname,
      serverName: p.serverName,
      ...p.activeSession,
    }));
    return {
      namespace: RESCUE_SHARD_NAMESPACE,
      localHostname: os.hostname(),
      localUser: os.userInfo().username || 'root',
      localRevision: data.revision,
      updatedAt: data.updatedAt,
      shardChannel: this.getShardChannelStatus(),
      syncMeta: this._readSyncMeta(),
      profiles,
      activeSessions,
    };
  }

  _enqueueSync(fn) {
    const next = this._syncQueue.then(fn, fn);
    this._syncQueue = next.catch(() => {});
    return next;
  }

  async _maybeAutoSyncUnlocked() {
    const ch = this.getShardChannelStatus();
    if (!ch.ready) {
      return { attempted: false, reason: 'shard_not_ready' };
    }
    try {
      const res = await this._syncWithAuthUnlocked({ mode: 'sync' });
      return { attempted: true, ok: true, ...res };
    } catch (err) {
      return {
        attempted: true,
        ok: false,
        conflict: err?.code === 'AUTH_GITHUB_CONFLICT',
        code: err?.code || 'RESCUE_SYNC_ERROR',
        error: err?.message || String(err),
      };
    }
  }

  async syncWithAuth({ mode = 'sync' } = {}) {
    return this._enqueueSync(() => this._syncWithAuthUnlocked({ mode }));
  }

  async _syncWithAuthUnlocked({ mode = 'sync' } = {}) {
      const auth = this.getAuthService();
      if (!auth || typeof auth.pullPluginShard !== 'function' || typeof auth.pushPluginShard !== 'function') {
        throw createRescueError('AUTH_UNAVAILABLE', '未检测到支持分片加密同步的凭据中心插件 (@wgq/dsh-auth)', 503);
      }
      const ch = this.getShardChannelStatus();
      if (!ch.ready) {
        throw createRescueError('AUTH_SHARD_NOT_READY', '请先在凭据中心 (@wgq/dsh-auth) 配置并验证 GitHub 私有仓库后再同步应急通道', 400);
      }

      const meta = { consumer: AUTH_CONSUMER_ID, origin: 'ui', purpose: `rescue.${mode}` };
      const local = this._readStoreData();
      const syncMeta = this._readSyncMeta();

      try {
        if (mode === 'pull' || mode === 'force-pull') {
          const remote = await auth.pullPluginShard(RESCUE_SHARD_NAMESPACE, meta);
          if (!remote.exists || !remote.data) {
            this._writeSyncMeta({
              lastSyncAt: new Date().toISOString(),
              lastSyncDirection: 'noop',
              lastSyncOk: true,
              lastSyncError: '',
            });
            return { direction: 'noop', revision: local.revision, count: local.profiles.length };
          }
          const remoteData = normalizeStoreData(remote.data);
          const localPristine = local.profiles.length === 0 && Object.keys(local.deletedIds).length === 0;
          const nextData = mode === 'force-pull'
            ? remoteData
            : (localPristine ? remoteData : mergeRescueData(local, remoteData));
          this._writeStoreData(nextData);
          this._writeSyncMeta({
            remoteSha: remote.sha || '',
            remoteRevision: Number(remote.revision || nextData.revision || 0),
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: mode,
            lastSyncOk: true,
            lastSyncError: '',
          });
          return { direction: mode, revision: nextData.revision, count: nextData.profiles.length, sha: remote.sha || '' };
        }

        if (mode === 'push' || mode === 'force-push') {
          const pushed = await auth.pushPluginShard(
            RESCUE_SHARD_NAMESPACE,
            local,
            {
              revision: local.revision || 1,
              expectedSha: mode === 'force-push' ? '' : (syncMeta.remoteSha || ''),
              force: mode === 'force-push',
            },
            meta,
          );
          this._writeSyncMeta({
            remoteSha: pushed.sha || '',
            remoteRevision: Number(local.revision || 1),
            lastCommitSha: pushed.commitSha || '',
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: mode,
            lastSyncOk: true,
            lastSyncError: '',
          });
          return { direction: mode, revision: local.revision, count: local.profiles.length, sha: pushed.sha || '' };
        }

        // Smart bidirectional 'sync'
        const remote = await auth.pullPluginShard(RESCUE_SHARD_NAMESPACE, meta);
        if (!remote.exists || !remote.data) {
          if (local.profiles.length === 0 && Object.keys(local.deletedIds).length === 0) {
            this._writeSyncMeta({
              lastSyncAt: new Date().toISOString(),
              lastSyncDirection: 'noop',
              lastSyncOk: true,
              lastSyncError: '',
            });
            return { direction: 'noop', revision: local.revision, count: 0 };
          }
          const pushed = await auth.pushPluginShard(
            RESCUE_SHARD_NAMESPACE,
            local,
            { revision: Math.max(1, local.revision), expectedSha: '' },
            meta,
          );
          this._writeSyncMeta({
            remoteSha: pushed.sha || '',
            remoteRevision: Math.max(1, local.revision),
            lastCommitSha: pushed.commitSha || '',
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'push',
            lastSyncOk: true,
            lastSyncError: '',
          });
          return { direction: 'push', revision: local.revision, count: local.profiles.length, sha: pushed.sha || '' };
        }

        const remoteData = normalizeStoreData(remote.data);
        const sameSha = Boolean(syncMeta.remoteSha && syncMeta.remoteSha === remote.sha);
        if (sameSha && local.revision === remoteData.revision) {
          this._writeSyncMeta({
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'up-to-date',
            lastSyncOk: true,
            lastSyncError: '',
          });
          return { direction: 'up-to-date', revision: local.revision, count: local.profiles.length, sha: remote.sha || '' };
        }

        if (local.profiles.length === 0 && Object.keys(local.deletedIds).length === 0 && local.revision === 0) {
          this._writeStoreData(remoteData);
          this._writeSyncMeta({
            remoteSha: remote.sha || '',
            remoteRevision: remoteData.revision,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'pull',
            lastSyncOk: true,
            lastSyncError: '',
          });
          return { direction: 'pull', revision: remoteData.revision, count: remoteData.profiles.length, sha: remote.sha || '' };
        }

        const merged = mergeRescueData(local, remoteData);
        const pushed = await auth.pushPluginShard(
          RESCUE_SHARD_NAMESPACE,
          merged,
          { revision: merged.revision, expectedSha: remote.sha || '' },
          meta,
        );
        this._writeStoreData(merged);
        this._writeSyncMeta({
          remoteSha: pushed.sha || '',
          remoteRevision: merged.revision,
          lastCommitSha: pushed.commitSha || '',
          lastSyncAt: new Date().toISOString(),
          lastSyncDirection: 'merge',
          lastSyncOk: true,
          lastSyncError: '',
        });
        return { direction: 'merge', revision: merged.revision, count: merged.profiles.length, sha: pushed.sha || '' };
      } catch (err) {
        this._writeSyncMeta({
          lastSyncAt: new Date().toISOString(),
          lastSyncOk: false,
          lastSyncError: err?.message || String(err),
        });
        throw err;
      }
  }

  async upsertProfile(input = {}, id = null) {
    return this._enqueueSync(async () => {
      const data = this._readStoreData();
      const existingIdx = id ? data.profiles.findIndex(p => p.id === id) : -1;
      if (id && existingIdx < 0) {
        throw createRescueError('RESCUE_NOT_FOUND', `未找到应急通道条目: ${id}`, 404);
      }
      const existing = existingIdx >= 0 ? data.profiles[existingIdx] : null;
      const record = buildRescueProfile(input, existing);
      const profiles = [...data.profiles];
      if (existingIdx >= 0) {
        profiles[existingIdx] = record;
      } else {
        profiles.unshift(record);
      }
      const deletedIds = { ...data.deletedIds };
      delete deletedIds[record.id];

      const saved = this._writeStoreData({
        ...data,
        revision: data.revision + 1,
        updatedAt: record.updatedAt,
        profiles,
        deletedIds,
      });
      const sync = await this._maybeAutoSyncUnlocked();
      return {
        profile: toRescueProfileSummary(record, this._sessions.get(record.id) || null),
        sync,
        revision: saved.revision,
      };
    });
  }

  async deleteProfile(id) {
    const targetId = String(id || '').trim();
    if (this._sessions.has(targetId)) {
      await this.stopSession(targetId, { reason: 'profile-deleted' }).catch(() => {});
    }
    return this._enqueueSync(async () => {
      const data = this._readStoreData();
      const existing = data.profiles.find(p => p.id === targetId);
      if (!existing) {
        throw createRescueError('RESCUE_NOT_FOUND', `未找到应急通道条目: ${targetId}`, 404);
      }
      const now = new Date().toISOString();
      const profiles = data.profiles.filter(p => p.id !== targetId);
      const deletedIds = { ...data.deletedIds, [targetId]: now };
      this._writeStoreData({
        ...data,
        revision: data.revision + 1,
        updatedAt: now,
        profiles,
        deletedIds,
      });
      const sync = await this._maybeAutoSyncUnlocked();
      return { deletedId: targetId, sync };
    });
  }

  async importFromToml(input = {}) {
    let rawText = typeof input.toml === 'string' ? input.toml : '';
    let sourceLabel = 'pasted-toml';
    if (!rawText.trim()) {
      const filePath = String(input.filePath || '').trim();
      if (!filePath) {
        throw createRescueError('RESCUE_INVALID_INPUT', '请提供 frpc.toml 文件路径或粘贴配置内容', 400);
      }
      const read = await readLocalFrpcToml(filePath, {
        sudoPassword: input.sudoPassword || '',
        homeDir: this.homeDir,
      });
      rawText = read.content;
      sourceLabel = read.path;
    }

    const parsed = parseFrpcTomlStcp(rawText);
    if (!parsed.serverAddr) {
      throw createRescueError('RESCUE_TOML_INVALID', '未能从配置中解析出 serverAddr', 400);
    }
    if (parsed.stcpProxies.length === 0) {
      throw createRescueError('RESCUE_NO_STCP', `共检测到 ${parsed.totalProxies} 条隧道，但没有 type = "stcp" 的加密应急隧道`, 400);
    }

    const defaultHost = sanitizeLine(input.targetHostname || os.hostname(), 128);
    const defaultUser = sanitizeLine(input.sshUser || os.userInfo().username || 'root', 64) || 'root';

    const candidates = parsed.stcpProxies.map(p => ({
      serverName: p.name,
      serverAddr: parsed.serverAddr,
      serverPort: parsed.serverPort,
      tlsEnable: parsed.tlsEnable,
      localIP: p.localIP,
      localPort: p.localPort,
      hasAuthToken: Boolean(parsed.authToken),
      authTokenHint: secretFingerprintHint(parsed.authToken),
      hasSecretKey: Boolean(p.secretKey),
      secretKeyHint: secretFingerprintHint(p.secretKey),
      suggestedName: `${defaultHost} · ${p.name}`,
      suggestedTargetHostname: defaultHost,
      suggestedSshUser: defaultUser,
    }));

    if (input.dryRun === true) {
      return {
        source: sourceLabel,
        serverAddr: parsed.serverAddr,
        serverPort: parsed.serverPort,
        tlsEnable: parsed.tlsEnable,
        hasAuthToken: Boolean(parsed.authToken),
        candidates,
      };
    }

    const selectedNames = Array.isArray(input.selectedNames) && input.selectedNames.length > 0
      ? new Set(input.selectedNames.map(s => String(s || '').trim()))
      : null;

    const toImport = parsed.stcpProxies.filter(p => !selectedNames || selectedNames.has(p.name));
    if (toImport.length === 0) {
      throw createRescueError('RESCUE_INVALID_INPUT', '请至少勾选一条 STCP 隧道进行导入', 400);
    }

    return this._enqueueSync(async () => {
      const data = this._readStoreData();
      const profiles = [...data.profiles];
      const deletedIds = { ...data.deletedIds };
      const importedSummaries = [];
      const now = new Date().toISOString();

      for (const p of toImport) {
        if (!p.secretKey) continue;
        // Update existing matching (serverAddr, serverPort, serverName) or insert new
        const matchIdx = profiles.findIndex(x =>
          x.serverAddr === parsed.serverAddr
          && Number(x.serverPort) === Number(parsed.serverPort)
          && x.serverName === p.name,
        );
        const existing = matchIdx >= 0 ? profiles[matchIdx] : null;
        const customName = sanitizeLine(input.name || '', 120);
        const rec = buildRescueProfile({
          name: customName && toImport.length === 1 ? customName : (existing?.name || `${defaultHost} · ${p.name}`),
          targetHostname: input.targetHostname !== undefined ? input.targetHostname : (existing?.targetHostname || defaultHost),
          sshUser: input.sshUser !== undefined ? input.sshUser : (existing?.sshUser || defaultUser),
          sshPort: p.localPort || 22,
          serverAddr: parsed.serverAddr,
          serverPort: parsed.serverPort,
          tlsEnable: parsed.tlsEnable,
          authToken: parsed.authToken,
          serverName: p.name,
          secretKey: p.secretKey,
          defaultBindPort: input.defaultBindPort ?? existing?.defaultBindPort ?? 22080,
          ttlMinutes: input.ttlMinutes ?? existing?.ttlMinutes ?? 30,
          note: input.note !== undefined ? input.note : (existing?.note || `导入自 ${sourceLabel}`),
        }, existing);

        if (matchIdx >= 0) profiles[matchIdx] = rec;
        else profiles.unshift(rec);
        delete deletedIds[rec.id];
        importedSummaries.push(toRescueProfileSummary(rec, this._sessions.get(rec.id) || null));
      }

      if (importedSummaries.length === 0) {
        throw createRescueError('RESCUE_INVALID_INPUT', '所选 STCP 隧道缺少 secretKey，无法导入', 400);
      }

      this._writeStoreData({
        ...data,
        revision: data.revision + 1,
        updatedAt: now,
        profiles,
        deletedIds,
      });
      const sync = await this._maybeAutoSyncUnlocked();
      return {
        source: sourceLabel,
        imported: importedSummaries,
        sync,
      };
    });
  }

  async importFromClient(clientId, options = {}) {
    if (!this.apiJSON) {
      throw createRescueError('RESCUE_DAEMON_UNAVAILABLE', '无法访问本机 frpdeck 服务', 503);
    }
    const cid = String(clientId || '').trim();
    if (!cid) {
      throw createRescueError('RESCUE_INVALID_INPUT', '请指定要导入的客户端 ID', 400);
    }
    const res = await this.apiJSON('GET', `/api/v1/clients/${encodeURIComponent(cid)}/toml`);
    const toml = typeof res?.toml === 'string' ? res.toml : '';
    if (!toml.trim()) {
      throw createRescueError('RESCUE_TOML_EMPTY', '未能获取客户端 frpc.toml 配置', 400);
    }
    return this.importFromToml({
      ...options,
      toml,
      note: options.note || `导入自客户端 ${cid}`,
    });
  }

  async startSession(profileId, options = {}) {
    if (!this.apiJSON) {
      throw createRescueError('RESCUE_DAEMON_UNAVAILABLE', '独立 frpdeck 后台服务未运行，无法启动临时 STCP 访问器', 503);
    }
    const targetId = String(profileId || '').trim();
    const inFlight = this._startingPromises.get(targetId);
    if (inFlight) {
      return inFlight;
    }

    const run = (async () => {
      const data = this._readStoreData();
      const profile = data.profiles.find(p => p.id === targetId);
      if (!profile) {
        throw createRescueError('RESCUE_NOT_FOUND', `未找到应急通道条目: ${targetId}`, 404);
      }

      await this.reconcileActiveSessions();
      const existingSess = this._sessions.get(targetId);
      if (existingSess) {
        return {
          alreadyRunning: true,
          profile: toRescueProfileSummary(profile, existingSess),
          session: toRescueProfileSummary(profile, existingSess).activeSession,
        };
      }

      const bindAddr = '127.0.0.1';
      const rawBindPort = options.bindPort !== undefined && options.bindPort !== '' && options.bindPort !== null
        ? Number(options.bindPort)
        : Number(profile.defaultBindPort ?? 22080);

      let bindPort;
      if (rawBindPort === 0) {
        bindPort = await allocateFreePort(bindAddr);
      } else {
        bindPort = normalizePort(rawBindPort, 22080);
        const free = await isPortFree(bindPort, bindAddr);
        if (!free) {
          if (options.fallbackAutoPort !== false) {
            bindPort = await allocateFreePort(bindAddr);
          } else {
            throw createRescueError('RESCUE_PORT_BUSY', `本机端口 ${bindPort} 已被占用，请更换监听端口或留空自动分配`, 409);
          }
        }
      }

      const ttlMinutes = options.ttlMinutes !== undefined
        ? normalizeTtlMinutes(options.ttlMinutes, profile.ttlMinutes ?? 30)
        : Number(profile.ttlMinutes ?? 30);

      const clientName = `${RESCUE_CLIENT_PREFIX}${profile.id}`;
      // Clean any stale leftover temporary client with same name
      try {
        const clients = await this.apiJSON('GET', '/api/v1/clients');
        if (Array.isArray(clients)) {
          for (const c of clients) {
            if (c && c.name === clientName) {
              await this.apiJSON('POST', `/api/v1/clients/${encodeURIComponent(c.id)}/stop`).catch(() => {});
              await this.apiJSON('DELETE', `/api/v1/clients/${encodeURIComponent(c.id)}`).catch(() => {});
            }
          }
        }
      } catch {}

      const created = await this.apiJSON('POST', '/api/v1/clients', {
        name: clientName,
        serverAddr: profile.serverAddr,
        serverPort: Number(profile.serverPort) || 7000,
        token: profile.authToken || '',
        tlsEnable: Boolean(profile.tlsEnable),
        autoStart: false,
        proxies: [],
        visitors: [
          {
            name: `v-${profile.serverName}`,
            type: 'stcp',
            serverName: profile.serverName,
            secretKey: profile.secretKey,
            bindAddr,
            bindPort,
          },
        ],
      });

      const clientId = created?.id;
      if (!clientId) {
        throw createRescueError('RESCUE_START_FAILED', '创建临时 STCP 访问器客户端失败', 500);
      }
      this._knownRescueClientIds.add(String(clientId));

      try {
        await this.apiJSON('POST', `/api/v1/clients/${encodeURIComponent(clientId)}/start`);
      } catch (err) {
        await this.apiJSON('DELETE', `/api/v1/clients/${encodeURIComponent(clientId)}`).catch(() => {});
        this._knownRescueClientIds.delete(String(clientId));
        throw createRescueError('RESCUE_START_FAILED', `启动临时 STCP 访问器失败: ${err.message}`, 500);
      }

      const probe = await this.probePortFn(bindPort, { waitMs: 3500 }).catch(() => ({ connected: false, banner: '' }));
      const startedAt = new Date().toISOString();
      const expiresAt = ttlMinutes > 0
        ? new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString()
        : null;
      const sshCommand = buildSshRescueCommand(profile, bindPort, bindAddr);

      const sess = {
        profileId: profile.id,
        clientId,
        clientName,
        bindAddr,
        bindPort,
        startedAt,
        expiresAt,
        ttlMinutes,
        portListening: Boolean(probe?.connected),
        sshBanner: probe?.banner || '',
        sshCommand,
      };
      this._sessions.set(profile.id, sess);
      this._armSessionTimer(profile.id, sess);
      this._persistSessions();

      const summary = toRescueProfileSummary(profile, sess);
      return {
        alreadyRunning: false,
        profile: summary,
        session: summary.activeSession,
      };
    })();

    this._startingPromises.set(targetId, run);
    try {
      return await run;
    } finally {
      if (this._startingPromises.get(targetId) === run) {
        this._startingPromises.delete(targetId);
      }
    }
  }

  async stopSession(profileId, { reason = 'manual' } = {}) {
    const targetId = String(profileId || '').trim();
    this._clearSessionTimer(targetId);

    const sess = this._sessions.get(targetId);
    const clientName = `${RESCUE_CLIENT_PREFIX}${targetId}`;
    this._sessions.delete(targetId);
    this._persistSessions();

    if (this.apiJSON) {
      let stoppedIds = new Set();
      if (sess?.clientId) {
        await this.apiJSON('POST', `/api/v1/clients/${encodeURIComponent(sess.clientId)}/stop`).catch(() => {});
        await this.apiJSON('DELETE', `/api/v1/clients/${encodeURIComponent(sess.clientId)}`).catch(() => {});
        stoppedIds.add(sess.clientId);
      }
      try {
        const clients = await this.apiJSON('GET', '/api/v1/clients');
        if (Array.isArray(clients)) {
          for (const c of clients) {
            if (c && c.name === clientName && !stoppedIds.has(c.id)) {
              await this.apiJSON('POST', `/api/v1/clients/${encodeURIComponent(c.id)}/stop`).catch(() => {});
              await this.apiJSON('DELETE', `/api/v1/clients/${encodeURIComponent(c.id)}`).catch(() => {});
            }
          }
        }
      } catch {}
    }

    return { stopped: true, profileId: targetId, reason };
  }

  exportOfflineToml(profileId, { confirmExport = false, bindPort } = {}) {
    if (confirmExport !== true) {
      throw createRescueError('RESCUE_CONFIRM_REQUIRED', '导出离线配置包含明文密钥，需要显式确认 confirmExport: true', 400);
    }
    const targetId = String(profileId || '').trim();
    const data = this._readStoreData();
    const profile = data.profiles.find(p => p.id === targetId);
    if (!profile) {
      throw createRescueError('RESCUE_NOT_FOUND', `未找到应急通道条目: ${targetId}`, 404);
    }
    const port = bindPort ? normalizePort(bindPort, profile.defaultBindPort || 22080) : (profile.defaultBindPort || 22080);
    return {
      profileId: profile.id,
      name: profile.name,
      bindPort: port,
      toml: renderOfflineVisitorToml(profile, port),
      sshCommand: buildSshRescueCommand(profile, port, '127.0.0.1'),
    };
  }

  dispose() {
    // Only clear JS timers; NEVER kill an active rescue session during a DSH plugin reload.
    for (const timer of this._timers.values()) {
      clearTimeout(timer);
    }
    this._timers.clear();
  }
}
