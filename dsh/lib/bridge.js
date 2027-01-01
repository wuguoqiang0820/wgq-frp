import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_RELEASE_REPO,
  bootstrapKernel,
  canBuildFromSource,
  expectedAssetName,
  managedBinaryPath,
  mapGoArch,
  mapGoOS,
} from './bootstrap.js';
import { FRPDECK_TOOL_CATALOG } from './tools.js';
import {
  RescueManager,
  generateRescueSecretKey,
  isRescueClientName,
} from './rescue.js';

const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const API_PREFIX = '/api/frpdeck';
const DEFAULT_TARGET_URL = 'http://127.0.0.1:17500';
const SYSTEMD_UNIT_NAME = 'frpdeck.service';
const PLUGIN_CONFIG_FILE = 'dsh-plugin.json';
const PORT_NOTES_FILE = 'port-notes.json';
const FORBIDDEN_NOTE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_PORT_NOTE_SCOPES = 200;
const MAX_PORT_NOTES_PER_SCOPE = 500;

const AUTH_SSH_INJECT_ROUTES = new Map([
  ['/api/v1/deploy/test-ssh', 'ssh.test'],
  ['/api/v1/deploy/server', 'ssh.deploy'],
  ['/api/v1/deploy/uninstall', 'ssh.uninstall'],
  ['/api/v1/hub/register', 'ssh.hub-register'],
]);
const AUTH_HUB_LOGIN_ROUTE = '/api/v1/hub/login';

function expandHomeKeyPath(rawPath) {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  if (s === '~') return os.homedir();
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(os.homedir(), s.slice(2));
  }
  return s;
}

function parseAccountEndpoint(rawEndpoint) {
  const raw = String(rawEndpoint || '').trim();
  if (!raw) return { hubUrl: '', host: '', hubPort: 0 };
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      return {
        hubUrl: raw,
        host: u.hostname,
        hubPort: u.port ? Number(u.port) : (u.protocol === 'http:' ? 80 : 443),
      };
    } catch {
      return { hubUrl: raw, host: '', hubPort: 0 };
    }
  }
  // host:port or [ipv6]:port or bare host
  try {
    const u = new URL(`https://${raw}`);
    return {
      hubUrl: '',
      host: u.hostname,
      hubPort: u.port ? Number(u.port) : 0,
    };
  } catch {
    return { hubUrl: '', host: raw, hubPort: 0 };
  }
}

export function resolveFrpdeckBinary(rootDir = PLUGIN_ROOT, dataDir = resolveFrpdeckHome()) {
  if (process.env.FRPDECK_BIN && fs.existsSync(process.env.FRPDECK_BIN)) {
    return process.env.FRPDECK_BIN;
  }
  const isWin = process.platform === 'win32';
  const ext = isWin ? '.exe' : '';
  const goos = mapGoOS(process.platform);
  const goarch = mapGoArch(process.arch);
  const candidates = [
    path.join(rootDir, 'bin', `frpdeck${ext}`),
    path.join(rootDir, 'dist', `frpdeck-${goos}-${goarch}${ext}`),
    managedBinaryPath(dataDir),
    path.join(rootDir, `frpdeck${ext}`),
  ];
  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
    } catch {}
  }
  const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const cand = path.join(dir, `frpdeck${ext}`);
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
    } catch {}
  }
  return managedBinaryPath(dataDir);
}

function isLoopbackHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function formatHostPort(hostname, port) {
  const clean = String(hostname || '127.0.0.1').replace(/^\[|\]$/g, '');
  return clean.includes(':') ? `[${clean}]:${port}` : `${clean}:${port}`;
}

function quoteSystemdArg(val) {
  const s = String(val ?? '');
  if (/[\r\n\0]/.test(s)) {
    throw new Error('路径包含非法控制字符');
  }
  return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;
}

function formatSystemdPath(val) {
  const s = String(val ?? '');
  if (/[\r\n\0]/.test(s)) {
    throw new Error('路径包含非法控制字符');
  }
  if (!path.isAbsolute(s)) {
    throw new Error(`systemd 路径必须为绝对路径: ${s}`);
  }
  return s.replace(/%/g, '%%');
}

export function renderSystemdUnit({ workingDirectory, dataDir, bin, addr }) {
  return [
    '[Unit]',
    'Description=FRPDeck local control plane and built-in frpc daemon',
    'After=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    `WorkingDirectory=${formatSystemdPath(workingDirectory)}`,
    `Environment=${quoteSystemdArg(`FRPDECK_HOME=${dataDir}`)}`,
    `ExecStart=${quoteSystemdArg(bin)} serve --addr ${quoteSystemdArg(addr)} --home ${quoteSystemdArg(dataDir)}`,
    'Restart=on-failure',
    'RestartSec=3s',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');
}

export function resolveFrpdeckHome() {
  return process.env.FRPDECK_HOME || path.join(os.homedir(), '.frpdeck');
}

export function resolveTargetUrl() {
  const raw = (process.env.FRPDECK_URL || DEFAULT_TARGET_URL).trim().replace(/\/+$/, '');
  const u = new URL(raw);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`FRPDECK_URL 协议不支持: ${u.protocol}`);
  }
  return {
    origin: u.origin,
    hostname: u.hostname,
    port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)),
    protocol: u.protocol,
  };
}

function runCmd(cmd, args, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: timeoutMs, encoding: 'utf8' }, (err, stdout, stderr) => {
      if (err) {
        const msg = String(stderr || stdout || err.message || err).trim();
        reject(new Error(msg || `${cmd} exited with error`));
        return;
      }
      resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Attach-first, zero-startup-overhead bridge between DSH and the independent
 * local `frpdeck serve` background service.
 *
 * - Never spawns child processes when DSH boots (0ms startup impact).
 * - Never kills the independent `frpdeck serve` daemon or running `frpc`
 *   tunnels when DSH reloads or exits.
 * - Optionally installs / starts / stops a persistent `systemd --user` unit
 *   (`frpdeck.service`) or detached background process ONLY on explicit user
 *   action from the plugin detail UI.
 */
export class FrpdeckBridge {
  constructor(ctx, options = {}) {
    this.ctx = ctx;
    this.pluginRoot = options.pluginRoot || PLUGIN_ROOT;
    this.dataDir = options.dataDir || resolveFrpdeckHome();
    this.binaryOverride = options.binary || '';
    this.target = options.targetUrl ? new URL(options.targetUrl) : null;
    this.releaseRepo = options.releaseRepo || process.env.FRPDECK_RELEASE_REPO || DEFAULT_RELEASE_REPO;
    this.releaseApiBase = options.releaseApiBase || process.env.FRPDECK_RELEASE_API_BASE || 'https://api.github.com';
    this.skipExecCheck = Boolean(options.skipExecCheck);
    this.defaultExposeAgentTools = Boolean(options.defaultExposeAgentTools);
    this.toolsController = null;
    this.routeDisposers = [];
    this._bootstrapPromise = null;
    this.disposed = false;
    this.rescue = new RescueManager({
      dataDir: this.dataDir,
      getAuthService: () => this._resolveWgqAuth(),
      apiJSON: (method, apiPath, body) => this.apiJSON(method, apiPath, body),
      homeDir: options.homeDir,
      probePortFn: options.rescueProbePortFn,
    });
  }

  attachToolsController(controller) {
    this.toolsController = controller;
    if (controller) {
      const cfg = this.readPluginConfig();
      controller.sync(cfg.exposeAgentTools);
    }
  }

  _pluginConfigPath() {
    return path.join(this.dataDir, PLUGIN_CONFIG_FILE);
  }

  readPluginConfig() {
    try {
      const raw = fs.readFileSync(this._pluginConfigPath(), 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.exposeAgentTools === 'boolean') {
        return { exposeAgentTools: parsed.exposeAgentTools };
      }
    } catch {}
    return { exposeAgentTools: this.defaultExposeAgentTools };
  }

  updatePluginConfig(patch = {}) {
    const cur = this.readPluginConfig();
    const next = {
      exposeAgentTools: typeof patch.exposeAgentTools === 'boolean' ? patch.exposeAgentTools : cur.exposeAgentTools,
    };
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    const cfgPath = this._pluginConfigPath();
    const tmpPath = `${cfgPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmpPath, cfgPath);
    if (this.toolsController) {
      this.toolsController.sync(next.exposeAgentTools);
    }
    return next;
  }

  _portNotesPath() {
    return path.join(this.dataDir, PORT_NOTES_FILE);
  }

  readPortNotes() {
    const out = Object.create(null);
    try {
      const raw = fs.readFileSync(this._portNotesPath(), 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [scope, entries] of Object.entries(parsed)) {
          if (!scope || FORBIDDEN_NOTE_KEYS.has(scope) || !entries || typeof entries !== 'object' || Array.isArray(entries)) {
            continue;
          }
          const cleanEntries = Object.create(null);
          for (const [k, v] of Object.entries(entries)) {
            if (!k || FORBIDDEN_NOTE_KEYS.has(k) || typeof v !== 'string') continue;
            const trimmed = v.trim().slice(0, 240);
            if (trimmed) cleanEntries[k] = trimmed;
          }
          if (Object.keys(cleanEntries).length) {
            out[scope] = cleanEntries;
          }
        }
      }
    } catch {}
    return JSON.parse(JSON.stringify(out));
  }

  updatePortNote(patch = {}) {
    const scope = String(patch?.scope || '').trim();
    const key = String(patch?.key || '').trim();
    const note = String(patch?.note ?? '').replace(/[\r\n\0]+/g, ' ').trim();
    if (!scope || scope.length > 128 || /[\r\n\0]/.test(scope) || FORBIDDEN_NOTE_KEYS.has(scope)) {
      throw new Error('无效的节点或作用域标识');
    }
    if (!key || key.length > 128 || /[\r\n\0]/.test(key) || FORBIDDEN_NOTE_KEYS.has(key)) {
      throw new Error('无效的端口标识');
    }
    if (note.length > 240) {
      throw new Error('端口用途说明不能超过 240 个字符');
    }
    const all = this.readPortNotes();
    const existedScope = Boolean(all[scope] && typeof all[scope] === 'object');
    const bucket = existedScope ? { ...all[scope] } : {};
    if (note) {
      if (!existedScope && Object.keys(all).length >= MAX_PORT_NOTE_SCOPES) {
        throw new Error(`端口用途作用域数量已达上限 (${MAX_PORT_NOTE_SCOPES})`);
      }
      if (!Object.prototype.hasOwnProperty.call(bucket, key) && Object.keys(bucket).length >= MAX_PORT_NOTES_PER_SCOPE) {
        throw new Error(`单节点端口用途备注数量已达上限 (${MAX_PORT_NOTES_PER_SCOPE})`);
      }
      bucket[key] = note;
    } else {
      delete bucket[key];
    }
    if (Object.keys(bucket).length) {
      all[scope] = bucket;
    } else {
      delete all[scope];
    }
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    const notesPath = this._portNotesPath();
    const tmpPath = `${notesPath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(tmpPath, `${JSON.stringify(all, null, 2)}\n`, { mode: 0o600 });
      fs.renameSync(tmpPath, notesPath);
    } catch (err) {
      try { fs.unlinkSync(tmpPath); } catch {}
      throw err;
    }
    return all;
  }

  _agentToolsMeta() {
    const cfg = this.readPluginConfig();
    return {
      enabled: cfg.exposeAgentTools,
      registeredCount: this.toolsController ? this.toolsController.registeredCount() : 0,
      available: FRPDECK_TOOL_CATALOG,
    };
  }

  _resolveWgqAuth() {
    const ctx = this.ctx;
    if (!ctx || typeof ctx !== 'object') return null;
    const svc = typeof ctx.get === 'function' ? ctx.get('wgqAuth') : ctx.wgqAuth;
    if (!svc || typeof svc !== 'object' || svc.version !== 1 || typeof svc.getStatus !== 'function') {
      return null;
    }
    return svc;
  }

  _authHubSnapshot() {
    const auth = this._resolveWgqAuth();
    if (!auth) {
      return {
        available: false,
        state: 'unavailable',
        unlocked: false,
        expiresAt: null,
        sshHosts: [],
        accounts: [],
      };
    }
    const st = auth.getStatus();
    if (!st?.unlocked) {
      return {
        available: true,
        state: st?.state || 'locked',
        unlocked: false,
        expiresAt: null,
        sshHosts: [],
        accounts: [],
      };
    }
    return {
      available: true,
      state: st.state,
      unlocked: true,
      expiresAt: st.expiresAt || null,
      sshHosts: typeof auth.listSshHosts === 'function'
        ? auth.listSshHosts({ consumer: 'dsh-frpdeck' })
        : [],
      accounts: typeof auth.listAccounts === 'function'
        ? auth.listAccounts({
            consumer: 'dsh-frpdeck',
            service: 'frp-hub',
            requireFields: ['username', 'password'],
          })
        : [],
    };
  }

  async _injectAuthHubIntoBody(normalizedSubPath, body) {
    if (!body || typeof body !== 'object') return body;

    const sshPurpose = AUTH_SSH_INJECT_ROUTES.get(normalizedSubPath);
    if (sshPurpose && body.sshProfileId && !body.local) {
      const auth = this._resolveWgqAuth();
      if (!auth || typeof auth.resolveSshHost !== 'function') {
        throw Object.assign(new Error('未检测到凭据中心插件 (@wgq/dsh-auth)'), {
          statusCode: 503,
          code: 'AUTH_UNAVAILABLE',
        });
      }
      const profileId = String(body.sshProfileId).trim();
      const resolved = await auth.resolveSshHost(profileId, {
        consumer: 'dsh-frpdeck',
        purpose: sshPurpose,
        origin: 'ui',
      });
      let effectiveKeyPem = resolved.privateKey ? String(resolved.privateKey) : '';
      if (!effectiveKeyPem && resolved.keyPath) {
        const expanded = expandHomeKeyPath(resolved.keyPath);
        if (!fs.existsSync(expanded)) {
          throw Object.assign(new Error(`凭据中心引用的私钥文件不存在: ${expanded}`), {
            statusCode: 400,
            code: 'AUTH_KEY_FILE_MISSING',
          });
        }
        effectiveKeyPem = fs.readFileSync(expanded, 'utf8');
      }

      const next = { ...body };
      delete next.sshProfileId;
      next.host = String(resolved.host || '').trim();
      next.sshPort = Number(resolved.port) || 22;
      next.sshUser = String(resolved.user || 'root').trim() || 'root';
      if (resolved.password) next.sshPassword = String(resolved.password);
      if (effectiveKeyPem) next.sshKey = effectiveKeyPem;
      if (resolved.passphrase) next.sshKeyPass = String(resolved.passphrase);
      if (resolved.sudoPassword && !next.sudoPassword) next.sudoPassword = String(resolved.sudoPassword);
      if (resolved.insecureIgnoreHostKey) next.sshInsecure = true;
      return next;
    }

    if (normalizedSubPath === AUTH_HUB_LOGIN_ROUTE && body.accountProfileId) {
      const auth = this._resolveWgqAuth();
      if (!auth || typeof auth.resolveAccount !== 'function') {
        throw Object.assign(new Error('未检测到凭据中心插件 (@wgq/dsh-auth)'), {
          statusCode: 503,
          code: 'AUTH_UNAVAILABLE',
        });
      }
      const profileId = String(body.accountProfileId).trim();
      const resolved = await auth.resolveAccount(profileId, {
        consumer: 'dsh-frpdeck',
        purpose: 'hub.login',
        origin: 'ui',
      });

      const next = { ...body };
      delete next.accountProfileId;
      const parsedEp = parseAccountEndpoint(resolved.endpoint);
      if (!next.nodeId) {
        if (!next.hubUrl && parsedEp.hubUrl) next.hubUrl = parsedEp.hubUrl;
        if (!next.host && parsedEp.host) next.host = parsedEp.host;
        if ((!next.hubPort || Number(next.hubPort) <= 0) && parsedEp.hubPort > 0) {
          next.hubPort = parsedEp.hubPort;
        }
      }
      if (!next.name && resolved.name) next.name = String(resolved.name);
      next.username = String(resolved.username || '').trim();
      next.password = String(resolved.password || '');
      return next;
    }

    return body;
  }

  _readJsonBody(req, maxBytes = 64 * 1024) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          req.destroy();
          reject(new Error('请求体过大'));
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8').trim();
        if (!text) { resolve({}); return; }
        try { resolve(JSON.parse(text)); }
        catch { reject(new Error('无效的 JSON 请求体')); }
      });
      req.on('error', reject);
    });
  }

  _binary() {
    return this.binaryOverride || resolveFrpdeckBinary(this.pluginRoot, this.dataDir);
  }

  _transport(t) {
    return t.protocol === 'https:' ? https : http;
  }

  _target() {
    if (this.target) {
      return {
        origin: this.target.origin,
        hostname: this.target.hostname,
        port: Number(this.target.port || (this.target.protocol === 'https:' ? 443 : 80)),
        protocol: this.target.protocol,
      };
    }
    return resolveTargetUrl();
  }

  _readToken() {
    if (process.env.FRPDECK_API_TOKEN) return process.env.FRPDECK_API_TOKEN.trim();
    try {
      return fs.readFileSync(path.join(this.dataDir, 'api.token'), 'utf8').trim();
    } catch {
      return '';
    }
  }

  start() {
    // Zero-overhead boot: ONLY register the prefix route. Do NOT spawn or probe
    // anything during DSH startup so DSH boot time is completely unaffected.
    const webServer = this.ctx?.get?.('webServer');
    if (!webServer) return;
    const dispose = webServer.register({
      kind: 'prefix',
      path: API_PREFIX,
      auth: 'required',
      handler: (req, res) => {
        this.handleHttp(req, res).catch(err => {
          this._sendJson(res, 502, { ok: false, error: String(err?.message || err) });
        });
      },
    });
    this.routeDisposers.push(dispose);
  }

  _probeHealth() {
    const t = this._target();
    return new Promise(resolve => {
      const req = this._transport(t).get({
        hostname: t.hostname,
        port: t.port,
        path: '/api/v1/health',
        timeout: 900,
      }, res => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', d => { body += d; });
        res.on('end', () => {
          if (res.statusCode !== 200) { resolve(null); return; }
          try {
            const parsed = JSON.parse(body);
            resolve(parsed && parsed.ok ? (parsed.data || {}) : null);
          } catch { resolve(null); }
        });
      });
      req.on('error', () => resolve(null));
      req.on('timeout', () => { req.destroy(); resolve(null); });
    });
  }

  _unitPath() {
    return path.join(os.homedir(), '.config', 'systemd', 'user', SYSTEMD_UNIT_NAME);
  }

  async _systemdStatus() {
    if (process.platform !== 'linux') {
      return { supported: false, installed: false, active: false, enabled: false, unitName: SYSTEMD_UNIT_NAME };
    }
    const unitFile = this._unitPath();
    const installed = fs.existsSync(unitFile);
    try {
      const { stdout } = await runCmd('systemctl', [
        '--user', 'show', SYSTEMD_UNIT_NAME,
        '-p', 'LoadState', '-p', 'ActiveState', '-p', 'UnitFileState', '--no-pager',
      ], 2500);
      const kv = {};
      for (const line of stdout.split(/\r?\n/)) {
        const idx = line.indexOf('=');
        if (idx > 0) kv[line.slice(0, idx)] = line.slice(idx + 1).trim();
      }
      return {
        supported: true,
        installed: installed || (kv.LoadState && kv.LoadState !== 'not-found'),
        active: kv.ActiveState === 'active',
        activeState: kv.ActiveState || 'inactive',
        enabled: kv.UnitFileState === 'enabled',
        unitName: SYSTEMD_UNIT_NAME,
        unitPath: unitFile,
      };
    } catch {
      return { supported: false, installed, active: false, enabled: false, unitName: SYSTEMD_UNIT_NAME, unitPath: unitFile };
    }
  }

  async getMeta() {
    const t = this._target();
    const [health, systemd] = await Promise.all([this._probeHealth(), this._systemdStatus()]);
    const ready = Boolean(health);
    const bin = this._binary();
    return {
      ready,
      running: ready,
      independent: true,
      isLocalTarget: isLoopbackHost(t.hostname),
      targetUrl: t.origin,
      port: t.port,
      binary: bin,
      binaryExists: fs.existsSync(bin),
      managedBinaryPath: managedBinaryPath(this.dataDir),
      canLocalBuild: canBuildFromSource(this.pluginRoot),
      releaseRepo: this.releaseRepo,
      expectedAsset: expectedAssetName(),
      dataDir: this.dataDir,
      embedded: health?.embedded || null,
      systemd,
      agentTools: this._agentToolsMeta(),
      authHub: this._authHubSnapshot(),
      rescueShard: this.rescue.getShardChannelStatus(),
      lastError: ready ? '' : `独立后台服务 (${t.origin}) 当前未运行`,
    };
  }

  async _waitReady(timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const h = await this._probeHealth();
      if (h) return true;
      await sleep(150);
    }
    return false;
  }

  async startBackgroundService() {
    const t = this._target();
    if (!isLoopbackHost(t.hostname)) {
      throw new Error(`当前 FRPDECK_URL (${t.origin}) 指向远端主机，无法在本机拉起后台服务`);
    }
    const existing = await this._probeHealth();
    if (existing) return this.getMeta();

    const sd = await this._systemdStatus();
    if (sd.supported && sd.installed) {
      await runCmd('systemctl', ['--user', 'start', SYSTEMD_UNIT_NAME], 10000);
      await this._waitReady(8000);
      return this.getMeta();
    }

    const bin = this._binary();
    if (!fs.existsSync(bin)) {
      throw new Error(`找不到 frpdeck 可执行文件 (${bin})，请先编译 ./bin/frpdeck`);
    }
    const logDir = path.join(this.dataDir, 'logs');
    fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
    const logFd = fs.openSync(path.join(logDir, 'frpdeck-serve.log'), 'a');
    try {
      const child = spawn(bin, ['serve', '--addr', formatHostPort(t.hostname, t.port), '--home', this.dataDir], {
        cwd: this.pluginRoot,
        env: { ...process.env, FRPDECK_HOME: this.dataDir },
        detached: true,
        stdio: ['ignore', logFd, logFd],
        windowsHide: true,
      });
      // Completely detached from DSH: survives DSH restart/unload!
      child.unref();
    } finally {
      try { fs.closeSync(logFd); } catch {}
    }
    const ok = await this._waitReady(8000);
    if (!ok) {
      throw new Error(`已拉起独立后台进程，但 ${t.origin} 暂未就绪；请查看 ${path.join(logDir, 'frpdeck-serve.log')}`);
    }
    return this.getMeta();
  }

  async installSystemdService() {
    if (process.platform !== 'linux') {
      throw new Error('仅 Linux 支持 systemd --user 常驻服务；Windows 可直接点击「后台启动独立服务」');
    }
    const t = this._target();
    if (!isLoopbackHost(t.hostname)) {
      throw new Error(`当前 FRPDECK_URL (${t.origin}) 指向远端主机，不能在本机安装 systemd 服务`);
    }
    const bin = this._binary();
    if (!fs.existsSync(bin)) {
      throw new Error(`找不到 frpdeck 可执行文件 (${bin})`);
    }
    const unitFile = this._unitPath();
    fs.mkdirSync(path.dirname(unitFile), { recursive: true });
    const unit = renderSystemdUnit({
      workingDirectory: this.pluginRoot,
      dataDir: this.dataDir,
      bin,
      addr: formatHostPort(t.hostname, t.port),
    });
    fs.writeFileSync(unitFile, unit, { mode: 0o644 });
    await runCmd('systemctl', ['--user', 'daemon-reload'], 8000);
    await runCmd('systemctl', ['--user', 'enable', SYSTEMD_UNIT_NAME], 8000);
    // Only start via systemd if port isn't already held by a manually started instance.
    const alreadyUp = await this._probeHealth();
    if (!alreadyUp) {
      await runCmd('systemctl', ['--user', 'start', SYSTEMD_UNIT_NAME], 10000);
      await this._waitReady(8000);
    }
    return this.getMeta();
  }

  async systemdAction(action) {
    if (process.platform !== 'linux') {
      throw new Error('仅 Linux 支持 systemd --user 服务管理');
    }
    if (action === 'uninstall') {
      await runCmd('systemctl', ['--user', 'disable', '--now', SYSTEMD_UNIT_NAME], 10000).catch(() => {});
      try { fs.unlinkSync(this._unitPath()); } catch {}
      await runCmd('systemctl', ['--user', 'daemon-reload'], 8000).catch(() => {});
      return this.getMeta();
    }
    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
      throw new Error(`不支持的服务动作: ${action}`);
    }
    await runCmd('systemctl', ['--user', action, SYSTEMD_UNIT_NAME], 10000);
    if (action !== 'stop') await this._waitReady(8000);
    return this.getMeta();
  }

  async bootstrapService(body = {}) {
    const t = this._target();
    if (!isLoopbackHost(t.hostname)) {
      throw new Error(`当前 FRPDECK_URL (${t.origin}) 指向远端主机，无法在本机安装内核`);
    }
    if (this._bootstrapPromise) {
      return this._bootstrapPromise;
    }
    const run = async () => {
      const mode = body.mode === 'release' || body.mode === 'build' ? body.mode : 'auto';
      const result = await bootstrapKernel({
        mode,
        pluginRoot: this.pluginRoot,
        dataDir: this.dataDir,
        repo: this.releaseRepo,
        apiBase: this.releaseApiBase,
        version: typeof body.version === 'string' ? body.version.trim() : '',
        mirror: typeof body.mirror === 'string' ? body.mirror.trim() : '',
        skipExecCheck: this.skipExecCheck,
      });
      // Prefer the freshly installed managed binary for subsequent actions in this session.
      this.binaryOverride = result.binary;

      if (body.installSystemd && process.platform === 'linux') {
        const sd = await this._systemdStatus();
        await this.installSystemdService();
        if (sd.active) {
          await this.systemdAction('restart');
        }
      } else if (body.startAfter !== false) {
        const existing = await this._probeHealth();
        if (!existing) {
          await this.startBackgroundService();
        }
      }
      const meta = await this.getMeta();
      return { ...meta, bootstrap: result };
    };
    this._bootstrapPromise = run().finally(() => {
      this._bootstrapPromise = null;
    });
    return this._bootstrapPromise;
  }

  async apiJSON(method, apiPath, body) {
    const t = this._target();
    const token = this._readToken();
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    return new Promise((resolve, reject) => {
      const headers = {
        Accept: 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      };
      if (payload) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = String(payload.length);
      }
      const req = this._transport(t).request({
        hostname: t.hostname,
        port: t.port,
        path: apiPath,
        method,
        headers,
        timeout: 30000,
      }, res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try { parsed = JSON.parse(text); } catch {}
          if (res.statusCode >= 200 && res.statusCode < 300 && parsed && parsed.ok !== false) {
            resolve(parsed.data !== undefined ? parsed.data : parsed);
            return;
          }
          reject(new Error((parsed && parsed.error) || `HTTP ${res.statusCode}: ${text.slice(0, 240)}`));
        });
      });
      req.on('error', err => reject(new Error(`无法连接本机独立 frpdeck 服务 (${t.origin}): ${err.message}`)));
      req.on('timeout', () => req.destroy(new Error(`连接 frpdeck 服务 (${t.origin}) 超时`)));
      if (payload) req.write(payload);
      req.end();
    });
  }

  _sendJson(res, status, payload) {
    if (res.headersSent) return;
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(JSON.stringify(payload));
  }

  async handleHttp(req, res) {
    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
    const subPath = pathname.startsWith(API_PREFIX) ? pathname.slice(API_PREFIX.length) || '/' : pathname;

    if (subPath === '/meta' && req.method === 'GET') {
      this._sendJson(res, 200, { ok: true, data: await this.getMeta() });
      return;
    }
    if (subPath === '/plugin-config' && req.method === 'GET') {
      this._sendJson(res, 200, { ok: true, data: { ...this.readPluginConfig(), agentTools: this._agentToolsMeta() } });
      return;
    }
    if (subPath === '/plugin-config' && (req.method === 'PUT' || req.method === 'POST')) {
      const body = await this._readJsonBody(req);
      this.updatePluginConfig(body);
      this._sendJson(res, 200, { ok: true, data: await this.getMeta() });
      return;
    }
    if (subPath === '/port-notes' && req.method === 'GET') {
      this._sendJson(res, 200, { ok: true, data: this.readPortNotes() });
      return;
    }
    if (subPath === '/port-notes' && (req.method === 'PUT' || req.method === 'POST')) {
      try {
        const body = await this._readJsonBody(req);
        this._sendJson(res, 200, { ok: true, data: this.updatePortNote(body) });
      } catch (err) {
        this._sendJson(res, 400, { ok: false, error: err?.message || '无效的端口备注请求' });
      }
      return;
    }
    if (subPath === '/service/start' && req.method === 'POST') {
      this._sendJson(res, 200, { ok: true, data: await this.startBackgroundService() });
      return;
    }
    if (subPath === '/service/bootstrap' && req.method === 'POST') {
      const body = await this._readJsonBody(req);
      this._sendJson(res, 200, { ok: true, data: await this.bootstrapService(body) });
      return;
    }
    if (subPath === '/service/install-systemd' && req.method === 'POST') {
      this._sendJson(res, 200, { ok: true, data: await this.installSystemdService() });
      return;
    }
    if (subPath === '/service/restart' && req.method === 'POST') {
      this._sendJson(res, 200, { ok: true, data: await this.systemdAction('restart') });
      return;
    }
    if (subPath === '/service/stop' && req.method === 'POST') {
      this._sendJson(res, 200, { ok: true, data: await this.systemdAction('stop') });
      return;
    }
    if (subPath === '/service/uninstall-systemd' && req.method === 'POST') {
      this._sendJson(res, 200, { ok: true, data: await this.systemdAction('uninstall') });
      return;
    }

    // ---------- STCP Rescue Channel (encrypted local + wgqAuth cloud shard) ----------
    if (subPath === '/rescue' || subPath.startsWith('/rescue/')) {
      try {
        if (subPath === '/rescue/status' && req.method === 'GET') {
          this._sendJson(res, 200, { ok: true, data: await this.rescue.getStatus({ reconcile: true }) });
          return;
        }
        if (subPath === '/rescue/generate-key' && req.method === 'POST') {
          this._sendJson(res, 200, { ok: true, data: { secretKey: generateRescueSecretKey() } });
          return;
        }
        if (subPath === '/rescue/sync' && req.method === 'POST') {
          const body = await this._readJsonBody(req);
          const allowed = new Set(['sync', 'pull', 'push', 'force-pull', 'force-push']);
          const mode = allowed.has(body?.mode) ? body.mode : 'sync';
          const sync = await this.rescue.syncWithAuth({ mode });
          const status = await this.rescue.getStatus({ reconcile: false });
          this._sendJson(res, 200, { ok: true, data: { ...status, sync } });
          return;
        }
        if (subPath === '/rescue/profiles' && req.method === 'POST') {
          const body = await this._readJsonBody(req, 128 * 1024);
          const saved = await this.rescue.upsertProfile(body, null);
          this._sendJson(res, 201, { ok: true, data: saved });
          return;
        }
        if (subPath === '/rescue/import-toml' && req.method === 'POST') {
          const body = await this._readJsonBody(req, 384 * 1024);
          const result = await this.rescue.importFromToml(body);
          this._sendJson(res, 200, { ok: true, data: result });
          return;
        }
        if (subPath === '/rescue/import-client' && req.method === 'POST') {
          const body = await this._readJsonBody(req);
          const result = await this.rescue.importFromClient(body?.clientId, body || {});
          this._sendJson(res, 200, { ok: true, data: result });
          return;
        }
        const rescueStartMatch = subPath.match(/^\/rescue\/profiles\/([A-Za-z0-9_-]+)\/start$/);
        if (rescueStartMatch && req.method === 'POST') {
          const body = await this._readJsonBody(req);
          const started = await this.rescue.startSession(rescueStartMatch[1], body || {});
          this._sendJson(res, 200, { ok: true, data: started });
          return;
        }
        const rescueStopMatch = subPath.match(/^\/rescue\/profiles\/([A-Za-z0-9_-]+)\/stop$/);
        if (rescueStopMatch && req.method === 'POST') {
          const stopped = await this.rescue.stopSession(rescueStopMatch[1], { reason: 'manual' });
          this._sendJson(res, 200, { ok: true, data: stopped });
          return;
        }
        const rescueExportMatch = subPath.match(/^\/rescue\/profiles\/([A-Za-z0-9_-]+)\/export-toml$/);
        if (rescueExportMatch && req.method === 'POST') {
          const body = await this._readJsonBody(req);
          const exported = this.rescue.exportOfflineToml(rescueExportMatch[1], body || {});
          this._sendJson(res, 200, { ok: true, data: exported });
          return;
        }
        const rescueItemMatch = subPath.match(/^\/rescue\/profiles\/([A-Za-z0-9_-]+)$/);
        if (rescueItemMatch) {
          const id = rescueItemMatch[1];
          if (req.method === 'PATCH' || req.method === 'PUT') {
            const body = await this._readJsonBody(req, 128 * 1024);
            const saved = await this.rescue.upsertProfile(body, id);
            this._sendJson(res, 200, { ok: true, data: saved });
            return;
          }
          if (req.method === 'DELETE') {
            const removed = await this.rescue.deleteProfile(id);
            this._sendJson(res, 200, { ok: true, data: removed });
            return;
          }
        }
        this._sendJson(res, 404, { ok: false, error: 'unknown rescue endpoint' });
      } catch (err) {
        const status = err && typeof err.statusCode === 'number' ? err.statusCode : 500;
        this._sendJson(res, status, {
          ok: false,
          code: err?.code || 'RESCUE_ERROR',
          conflict: err?.code === 'AUTH_GITHUB_CONFLICT',
          error: err?.message || String(err),
        });
      }
      return;
    }

    if (/[\r\n\0\\]/.test(subPath) || /%2e|%2f/i.test(subPath)) {
      this._sendJson(res, 400, { ok: false, error: 'invalid request path' });
      return;
    }
    const normalizedSubPath = path.posix.normalize(subPath);
    if (!normalizedSubPath.startsWith('/api/v1/') || subPath.includes('..')) {
      this._sendJson(res, 404, { ok: false, error: 'unknown frpdeck plugin endpoint' });
      return;
    }

    // Protect temporary rescue Visitor clients from exposing secretKey via regular client routes
    if (req.method === 'GET' && normalizedSubPath === '/api/v1/clients') {
      try {
        const list = await this.apiJSON('GET', '/api/v1/clients');
        this.rescue.rememberRescueClientIds(list);
        const filtered = Array.isArray(list) ? list.filter(c => !isRescueClientName(c?.name)) : [];
        this._sendJson(res, 200, { ok: true, data: filtered });
      } catch (err) {
        const t = this._target();
        this._sendJson(res, 503, {
          ok: false,
          code: 'daemon_offline',
          error: `独立后台服务 (${t.origin}) 未运行，请点击上方按钮启动或安装为系统后台服务 (${err.message})`,
        });
      }
      return;
    }
    const clientItemProxyMatch = normalizedSubPath.match(/^\/api\/v1\/clients\/([^/]+)(?:\/|$)/);
    if (clientItemProxyMatch) {
      let decodedId = clientItemProxyMatch[1];
      try { decodedId = decodeURIComponent(clientItemProxyMatch[1]); } catch {}
      if (await this.rescue.ensureRescueClientGuard(decodedId)) {
        this._sendJson(res, 403, {
          ok: false,
          code: 'RESCUE_CLIENT_PROTECTED',
          error: '该临时客户端由「应急通道」托管，禁止从普通客户端接口读取其密钥配置',
        });
        return;
      }
    }

    const t = this._target();
    const token = this._readToken();
    const upstreamPath = normalizedSubPath + search;
    const headers = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      const low = k.toLowerCase();
      if (low === 'host' || low === 'cookie' || low === 'origin' || low === 'referer' || low === 'authorization' || low === 'connection' || low === 'accept-encoding') {
        continue;
      }
      if (v !== undefined) headers[k] = v;
    }
    if (token) headers.Authorization = `Bearer ${token}`;

    // Optional decoupled wgqAuth injection for SSH & Hub login JSON POST routes.
    // Requests without sshProfileId / accountProfileId stay completely unchanged.
    let rewrittenBodyBuf = null;
    const canInjectRoute = req.method === 'POST'
      && (AUTH_SSH_INJECT_ROUTES.has(normalizedSubPath) || normalizedSubPath === AUTH_HUB_LOGIN_ROUTE);
    if (canInjectRoute) {
      let parsedBody;
      try {
        parsedBody = await this._readJsonBody(req, 512 * 1024);
      } catch (err) {
        this._sendJson(res, 400, { ok: false, error: err?.message || '无效的 JSON 请求体' });
        return;
      }
      try {
        const finalBody = await this._injectAuthHubIntoBody(normalizedSubPath, parsedBody);
        rewrittenBodyBuf = Buffer.from(JSON.stringify(finalBody), 'utf8');
      } catch (err) {
        const code = err && typeof err.statusCode === 'number' ? err.statusCode : 500;
        this._sendJson(res, code, {
          ok: false,
          code: err?.code || 'AUTH_INJECT_ERROR',
          error: err?.message || String(err),
        });
        return;
      }
      for (const k of Object.keys(headers)) {
        const low = k.toLowerCase();
        if (low === 'content-length' || low === 'transfer-encoding' || low === 'content-type') {
          delete headers[k];
        }
      }
      headers['Content-Type'] = 'application/json; charset=utf-8';
      headers['Content-Length'] = String(rewrittenBodyBuf.length);
    }

    const isSSE = normalizedSubPath.endsWith('/stream');

    await new Promise(resolve => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        resolve();
      };

      const upstream = this._transport(t).request({
        hostname: t.hostname,
        port: t.port,
        path: upstreamPath,
        method: req.method,
        headers,
      }, upRes => {
        const outHeaders = { ...upRes.headers };
        delete outHeaders['set-cookie'];
        if (isSSE) {
          outHeaders['cache-control'] = 'no-cache, no-transform';
          outHeaders['x-accel-buffering'] = 'no';
        }
        res.writeHead(upRes.statusCode || 502, outHeaders);
        if (isSSE && typeof res.flushHeaders === 'function') res.flushHeaders();
        upRes.pipe(res);
        upRes.on('end', finish);
        upRes.on('error', () => {
          try { res.end(); } catch {}
          finish();
        });
      });

      upstream.on('error', err => {
        try { req.unpipe(upstream); } catch {}
        if (!res.headersSent) {
          this._sendJson(res, 503, {
            ok: false,
            code: 'daemon_offline',
            error: `独立后台服务 (${t.origin}) 未运行，请点击上方按钮启动或安装为系统后台服务 (${err.message})`,
          });
        } else {
          try { res.end(); } catch {}
        }
        finish();
      });

      req.on('error', () => {
        if (!upstream.destroyed) upstream.destroy();
        finish();
      });

      res.on('close', () => {
        if (!upstream.destroyed) upstream.destroy();
        finish();
      });

      if (rewrittenBodyBuf !== null) {
        upstream.end(rewrittenBodyBuf);
      } else if (req.method === 'GET' || req.method === 'HEAD') {
        upstream.end();
      } else {
        req.pipe(upstream);
      }
    });
  }

  dispose() {
    // Only detach DSH HTTP routes — NEVER kill the independent frpdeck serve
    // background daemon or any active frpc tunnels!
    if (this.disposed) return;
    this.disposed = true;
    if (this.rescue) this.rescue.dispose();
    for (const d of this.routeDisposers.splice(0)) {
      try { d(); } catch {}
    }
  }
}
