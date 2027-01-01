import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import * as hostPlugin from '../index.js';
import { expectedAssetName, managedBinaryPath, parseSha256Sums } from '../lib/bootstrap.js';
import { FrpdeckBridge, renderSystemdUnit, resolveFrpdeckBinary } from '../lib/bridge.js';
import { createFrpdeckToolsController } from '../lib/tools.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function makeMockServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise(r => server.close(r)),
      });
    });
  });
}

function httpRequest(url, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path: opts.rawPath || (u.pathname + u.search),
      method: opts.method || 'GET',
      headers: opts.headers || {},
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(body); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, body, json });
      });
    });
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

test('DSH bundle manifest, exports, patch, icon, locales, and detail docs are valid', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'dsh-frpdeck');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.dsh?.bundle?.patch, './cordis.patch.yml');
  assert.equal(pkg.dsh?.client?.platform, 'web');
  assert.equal(pkg.dsh?.client?.immediately, true);
  assert.ok(pkg.dsh?.client?.inject?.includes('@deepseek-ai/dsh-client-ui-plugin-manager'));

  for (const key of ['.', './client', './package.json', './locale/*.json', './icon']) {
    assert.ok(pkg.exports[key], `missing export ${key}`);
  }

  const patch = fs.readFileSync(path.join(ROOT, 'cordis.patch.yml'), 'utf8');
  assert.match(patch, /name:\s*['"]?dsh-frpdeck['"]?/);
  assert.ok(fs.existsSync(path.join(ROOT, 'dsh/icon.svg')));

  for (const lang of ['zh', 'en']) {
    const loc = JSON.parse(fs.readFileSync(path.join(ROOT, `locale/${lang}.json`), 'utf8'));
    assert.ok(loc.meta?.title, `${lang} meta.title required`);
    assert.ok(loc.meta?.description, `${lang} meta.description required`);
    assert.ok(loc.meta?.detail, `${lang} meta.detail required`);
    const detailPath = path.join(ROOT, loc.meta.detail);
    assert.ok(fs.existsSync(detailPath), `${lang} detail doc missing: ${detailPath}`);
  }
});

test('Host apply() has zero startup overhead and keeps Agent tools OFF by default', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-dsh-home-'));
  const prevHome = process.env.FRPDECK_HOME;
  process.env.FRPDECK_HOME = tmpHome;

  const routes = [];
  const registeredTools = [];
  const cleanups = [];
  const ctx = {
    get(service) {
      if (service === 'webServer') {
        return {
          register(def) {
            routes.push({ def, disposed: false });
            const item = routes[routes.length - 1];
            return () => { item.disposed = true; };
          },
        };
      }
      if (service === 'tools') {
        return {
          register(def) {
            registeredTools.push({ def, disposed: false });
            const item = registeredTools[registeredTools.length - 1];
            return () => { item.disposed = true; };
          },
        };
      }
      return null;
    },
    effect(fn) {
      const dispose = fn();
      if (typeof dispose === 'function') cleanups.push(dispose);
    },
  };

  try {
    assert.equal(hostPlugin.name, 'dsh-frpdeck');
    assert.deepEqual(hostPlugin.inject, ['webServer', 'tools']);

    const t0 = Date.now();
    hostPlugin.apply(ctx);
    const elapsed = Date.now() - t0;

    assert.ok(elapsed < 200, `apply() should be instant without spawning child processes, took ${elapsed}ms`);
    assert.equal(routes.length, 1);
    assert.equal(routes[0].def.kind, 'prefix');
    assert.equal(routes[0].def.path, '/api/frpdeck');
    assert.equal(routes[0].def.auth, 'required');
    // Default OFF so Agent tool budget is untouched
    assert.equal(registeredTools.length, 0);

    for (const fn of cleanups) fn();
    assert.equal(routes[0].disposed, true);
  } finally {
    if (prevHome === undefined) delete process.env.FRPDECK_HOME;
    else process.env.FRPDECK_HOME = prevHome;
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('FrpdeckBridge hot-toggles Agent tools via /plugin-config, persists setting, proxies REST/SSE, and never kills external daemon', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-dsh-test-'));
  const token = 'test-secret-api-token-12345';
  fs.writeFileSync(path.join(tmpDir, 'api.token'), `${token}\n`, { mode: 0o600 });

  const seenHeaders = [];
  const upstream = await makeMockServer((req, res) => {
    seenHeaders.push({ url: req.url, method: req.method, headers: req.headers });
    if (req.url === '/api/v1/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { status: 'ok', embedded: { frpVersion: '0.72.1', frps: ['linux/amd64'], hub: ['linux/amd64'] } } }));
      return;
    }
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
      return;
    }
    if (req.url === '/api/v1/nodes') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'frpdeck_sid=leak' });
      res.end(JSON.stringify({ ok: true, data: [{ id: 'n1', name: 'aliyun', host: '1.2.3.4', bindPort: 7000, hubEnabled: true, hubLoggedIn: true, hubUsername: 'admin', hubRole: 'admin' }] }));
      return;
    }
    if (req.url === '/api/v1/clients') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: [{ id: 'c1', name: 'laptop', serverAddr: '1.2.3.4', serverPort: 7000, proxies: [{ name: 'ssh' }], builtin: { running: true, pid: 4242 } }] }));
      return;
    }
    if (req.url === '/api/v1/backups') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: [] }));
      return;
    }
    if (req.url === '/api/v1/clients/c1/reload' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { reloaded: true } }));
      return;
    }
    if (req.url === '/api/v1/deploy/jobs/job1/stream') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('event: log\ndata: {"line":"step 1"}\n\n');
      res.write('event: done\ndata: {"status":"success"}\n\n');
      res.end();
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'not found' }));
  });

  let routeHandler = null;
  const tools = new Map();
  const ctx = {
    get(svc) {
      if (svc === 'webServer') {
        return {
          register(def) {
            routeHandler = def.handler;
            return () => { routeHandler = null; };
          },
        };
      }
      if (svc === 'tools') {
        return {
          register(def) {
            tools.set(def.name, def);
            return () => { tools.delete(def.name); };
          },
        };
      }
      return null;
    },
  };

  const bridge = new FrpdeckBridge(ctx, { dataDir: tmpDir, targetUrl: upstream.url });
  const toolsController = createFrpdeckToolsController(ctx, bridge);
  bridge.attachToolsController(toolsController);
  bridge.start();

  const proxyHost = await makeMockServer((req, res) => {
    if (!routeHandler) { res.writeHead(404); res.end(); return; }
    routeHandler(req, res);
  });

  try {
    // 1. /api/frpdeck/meta reports independent online service + Agent tools OFF by default
    const metaRes = await httpRequest(`${proxyHost.url}/api/frpdeck/meta`);
    assert.equal(metaRes.status, 200);
    assert.equal(metaRes.json.ok, true);
    assert.equal(metaRes.json.data.ready, true);
    assert.equal(metaRes.json.data.independent, true);
    assert.equal(metaRes.json.data.embedded.frpVersion, '0.72.1');
    assert.equal(metaRes.json.data.agentTools.enabled, false);
    assert.equal(metaRes.json.data.agentTools.registeredCount, 0);
    assert.equal(tools.size, 0);

    // 2. Toggle Agent tools ON at runtime via PUT /api/frpdeck/plugin-config
    const enableRes = await httpRequest(`${proxyHost.url}/api/frpdeck/plugin-config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ exposeAgentTools: true }),
    });
    assert.equal(enableRes.status, 200);
    assert.equal(enableRes.json.data.agentTools.enabled, true);
    assert.equal(enableRes.json.data.agentTools.registeredCount, 2);
    assert.equal(tools.size, 2);

    // Verify persistence on disk
    const persisted = JSON.parse(fs.readFileSync(path.join(tmpDir, 'dsh-plugin.json'), 'utf8'));
    assert.equal(persisted.exposeAgentTools, true);

    // 3. Agent tools work while enabled
    const statusOut = await tools.get('frpdeck_status').execute({});
    assert.equal(statusOut.ok, true);
    assert.match(statusOut.summary, /aliyun/);
    assert.match(statusOut.summary, /PID=4242/);

    const ctrlOut = await tools.get('frpdeck_client_control').execute({ client: 'laptop', action: 'reload' });
    assert.equal(ctrlOut.ok, true);
    assert.match(ctrlOut.message, /reload/);

    // 4. Toggle Agent tools OFF at runtime -> immediately disposed
    const disableRes = await httpRequest(`${proxyHost.url}/api/frpdeck/plugin-config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ exposeAgentTools: false }),
    });
    assert.equal(disableRes.status, 200);
    assert.equal(disableRes.json.data.agentTools.enabled, false);
    assert.equal(disableRes.json.data.agentTools.registeredCount, 0);
    assert.equal(tools.size, 0);

    // 5. Proxy injects Bearer token, strips incoming cookie/origin/auth, and strips set-cookie
    const nodesRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/nodes`, {
      headers: {
        Cookie: 'dsh_session=should_not_leak',
        Origin: 'http://127.0.0.1:3080',
        Authorization: 'Bearer wrong',
      },
    });
    assert.equal(nodesRes.status, 200);
    assert.equal(nodesRes.json.data.length, 1);
    assert.equal(nodesRes.headers['set-cookie'], undefined);
    const nodeReq = seenHeaders.find(r => r.url === '/api/v1/nodes');
    assert.equal(nodeReq.headers.authorization, `Bearer ${token}`);
    assert.equal(nodeReq.headers.cookie, undefined);
    assert.equal(nodeReq.headers.origin, undefined);

    // 6. SSE stream passes through with no-cache headers
    const sseRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/deploy/jobs/job1/stream`);
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers['cache-control'] || '', /no-cache/);
    assert.match(sseRes.body, /event: log/);
    assert.match(sseRes.body, /event: done/);

    // 7. Disposing the plugin detaches routes without touching the external upstream daemon
    toolsController.dispose();
    bridge.dispose();
    assert.equal(routeHandler, null);
    const stillAlive = await httpRequest(`${upstream.url}/api/v1/health`);
    assert.equal(stillAlive.status, 200);
    assert.equal(stillAlive.json.ok, true);
  } finally {
    await proxyHost.close();
    await upstream.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FrpdeckBridge returns 503 daemon_offline without spawning when independent daemon is down', async () => {
  const probe = await makeMockServer((_req, res) => { res.end(); });
  const deadUrl = probe.url;
  await probe.close();

  let routeHandler = null;
  const ctx = {
    get(svc) {
      if (svc === 'webServer') {
        return {
          register(def) {
            routeHandler = def.handler;
            return () => { routeHandler = null; };
          },
        };
      }
      return null;
    },
  };
  const bridge = new FrpdeckBridge(ctx, { targetUrl: deadUrl });
  bridge.start();
  const proxyHost = await makeMockServer((req, res) => routeHandler(req, res));

  try {
    const metaRes = await httpRequest(`${proxyHost.url}/api/frpdeck/meta`);
    assert.equal(metaRes.status, 200);
    assert.equal(metaRes.json.data.ready, false);

    const apiRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/nodes`);
    assert.equal(apiRes.status, 503);
    assert.equal(apiRes.json.code, 'daemon_offline');

    // Path traversal attempts are rejected before hitting upstream (raw wire paths)
    const trav1 = await httpRequest(proxyHost.url, { rawPath: '/api/frpdeck/api/v1/../meta' });
    assert.ok(trav1.status === 400 || trav1.status === 404);
    const trav2 = await httpRequest(proxyHost.url, { rawPath: '/api/frpdeck/api/v1/%2e%2e/secret' });
    assert.equal(trav2.status, 400);
  } finally {
    bridge.dispose();
    await proxyHost.close();
  }
});

test('FrpdeckBridge refuses local service start/install/bootstrap when targeting non-loopback FRPDECK_URL', async () => {
  const bridge = new FrpdeckBridge(null, { targetUrl: 'http://192.168.1.99:17500' });
  await assert.rejects(() => bridge.startBackgroundService(), /远端主机/);
  await assert.rejects(() => bridge.bootstrapService({ mode: 'release' }), /远端主机/);
  if (process.platform === 'linux') {
    await assert.rejects(() => bridge.installSystemdService(), /远端主机/);
  }
});

test('renderSystemdUnit leaves WorkingDirectory unquoted so systemd accepts absolute paths', () => {
  const unit = renderSystemdUnit({
    workingDirectory: '/opt/dsh/plugins/frpdeck 100%',
    dataDir: '/home/alice/.frpdeck',
    bin: '/home/alice/.frpdeck/bin/frpdeck',
    addr: '127.0.0.1:17500',
  });
  assert.match(unit, /^WorkingDirectory=\/opt\/dsh\/plugins\/frpdeck 100%%$/m);
  assert.doesNotMatch(unit, /^WorkingDirectory="/m);
  assert.match(unit, /^Environment="FRPDECK_HOME=\/home\/alice\/\.frpdeck"$/m);
  assert.match(unit, /^ExecStart="\/home\/alice\/\.frpdeck\/bin\/frpdeck" serve --addr "127\.0\.0\.1:17500" --home "\/home\/alice\/\.frpdeck"$/m);
  assert.throws(() => renderSystemdUnit({
    workingDirectory: 'relative/dir',
    dataDir: '/home/alice/.frpdeck',
    bin: '/home/alice/.frpdeck/bin/frpdeck',
    addr: '127.0.0.1:17500',
  }), /绝对路径/);
});

test('Kernel bootstrap downloads release asset, enforces SHA256 verification, and resolves managed binary', async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-boot-data-'));
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-boot-root-'));
  const assetName = expectedAssetName();
  const fakeBinary = Buffer.from('#!/bin/sh\necho "frpdeck mock help"\nexit 0\n', 'utf8');
  const goodSha = crypto.createHash('sha256').update(fakeBinary).digest('hex');
  let serveBadChecksum = false;

  const mockGh = await makeMockServer((req, res) => {
    if (req.url === '/repos/test/repo/releases/latest') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        tag_name: 'v0.1.0',
        assets: [
          { name: assetName, browser_download_url: `${mockGh.url}/dl/${assetName}` },
          { name: 'SHA256SUMS.txt', browser_download_url: `${mockGh.url}/dl/SHA256SUMS.txt` },
        ],
      }));
      return;
    }
    if (req.url === `/dl/${assetName}`) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(fakeBinary);
      return;
    }
    if (req.url === '/dl/SHA256SUMS.txt') {
      const digest = serveBadChecksum ? '0'.repeat(64) : goodSha;
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`${digest}  ${assetName}\n`);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  // Also test parseSha256Sums directly
  const parsed = parseSha256Sums(`${goodSha}  dist/${assetName}\n`);
  assert.equal(parsed.get(assetName), goodSha);

  const bridge = new FrpdeckBridge(null, {
    pluginRoot: tmpRoot,
    dataDir: tmpData,
    targetUrl: 'http://127.0.0.1:17500',
    releaseRepo: 'test/repo',
    releaseApiBase: mockGh.url,
    skipExecCheck: process.platform === 'win32',
  });

  try {
    // 1. Tampered SHA256 must fail and leave no installed binary
    serveBadChecksum = true;
    await assert.rejects(() => bridge.bootstrapService({ mode: 'release', startAfter: false }), /SHA256 校验失败/);
    assert.equal(fs.existsSync(managedBinaryPath(tmpData)), false);

    // 2. Valid SHA256 installs atomically into <dataDir>/bin/frpdeck and passes --help exec check
    serveBadChecksum = false;
    const out = await bridge.bootstrapService({ mode: 'release', startAfter: false });
    assert.equal(out.bootstrap.method, 'release');
    assert.equal(out.bootstrap.version, 'v0.1.0');
    assert.equal(out.bootstrap.verifiedSha256, true);
    assert.equal(out.bootstrap.sha256, goodSha);
    assert.equal(out.binaryExists, true);
    assert.equal(resolveFrpdeckBinary(tmpRoot, tmpData), managedBinaryPath(tmpData));
  } finally {
    await mockGh.close();
    fs.rmSync(tmpData, { recursive: true, force: true });
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Client bundle registers Plugin Detail slots (bundle.config, detail.badge, detail.actions) with subject guards', () => {
  const clientCode = fs.readFileSync(path.join(ROOT, 'dsh/client.js'), 'utf8');
  let loadedModule = null;

  const sandbox = {
    window: {
      __ModuleLoader__: {
        load(spec) {
          loadedModule = spec;
        },
      },
    },
    console,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(clientCode, sandbox, { filename: 'dsh/client.js' });

  assert.ok(loadedModule, 'client bundle did not call window.__ModuleLoader__.load');
  assert.equal(loadedModule.id, 'dsh-frpdeck');

  const fakeReact = {
    createElement: (type, props, ...children) => ({ type, props, children }),
    useState: init => [typeof init === 'function' ? init() : init, () => {}],
    useEffect: () => {},
    useRef: init => ({ current: init }),
    useCallback: fn => fn,
  };

  const clientPlugin = loadedModule.factory(id => {
    if (id === 'react') return fakeReact;
    throw new Error(`unexpected require(${id})`);
  });

  assert.deepEqual(Array.from(clientPlugin.inject), ['slots']);

  const registrations = [];
  const ctx = {
    slots: {
      inject(_name, fn) { fn(); },
      register(meta, component) {
        registrations.push({ meta, component });
        return () => {};
      },
    },
  };

  clientPlugin.apply(ctx);

  const byName = Object.fromEntries(registrations.map(r => [r.meta.name, r]));
  assert.ok(byName['plugins.bundle.config'], 'must register plugins.bundle.config');
  assert.equal(byName['plugins.bundle.config'].meta.key, 'dsh-frpdeck');
  assert.ok(byName['plugins.detail.badge'], 'must register plugins.detail.badge');
  assert.ok(byName['plugins.detail.actions'], 'must register plugins.detail.actions');

  const otherBundle = { kind: 'bundle', pkg: { name: 'dsh-whaley' } };
  const myBundle = { kind: 'bundle', pkg: { name: 'dsh-frpdeck' } };
  const rowSubject = { kind: 'row', pkg: { name: 'dsh-frpdeck' }, row: { rowId: 'frpdeck' } };

  assert.equal(byName['plugins.detail.badge'].component({ subject: otherBundle }), null);
  assert.equal(byName['plugins.detail.badge'].component({ subject: rowSubject }), null);
  assert.notEqual(byName['plugins.detail.badge'].component({ subject: myBundle }), null);

  assert.equal(byName['plugins.detail.actions'].component({ subject: otherBundle }), null);
  assert.equal(byName['plugins.detail.actions'].component({ subject: rowSubject }), null);
  assert.notEqual(byName['plugins.detail.actions'].component({ subject: myBundle }), null);

  // Main console renders hero strip with Agent Tools toggle switch without crashing
  const rendered = byName['plugins.bundle.config'].component({ view: 'page' });
  assert.equal(rendered.type, 'div');
  assert.equal(rendered.props.className, 'fd-root');

  const json = JSON.stringify(rendered, (_k, v) => (typeof v === 'function' ? `[fn:${v.name}]` : v));
  assert.match(json, /fd-hero-grid/);
  assert.match(json, /Agent 工具开放/);
  assert.match(json, /fd-seg-tabs/);
});

test('FrpdeckBridge optional wgqAuth injection: exposes authHub in /meta and injects SSH & Hub credentials into upstream JSON without Go changes', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-auth-inject-'));
  const token = 'frpdeck-auth-test-token';
  fs.writeFileSync(path.join(tmpDir, 'api.token'), `${token}\n`, { mode: 0o600 });
  const keyFile = path.join(tmpDir, 'id_ed25519_test');
  fs.writeFileSync(keyFile, '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_FILE_KEY_PEM\n-----END OPENSSH PRIVATE KEY-----\n', { mode: 0o600 });

  const received = [];
  const upstream = await makeMockServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let json = null;
      try { json = raw ? JSON.parse(raw) : null; } catch {}
      if (req.url === '/api/v1/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, data: { status: 'ok' } }));
        return;
      }
      received.push({ method: req.method, url: req.url, body: json });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, data: { echoed: json?.host || json?.username || 'ok' } }));
    });
  });

  let unlocked = true;
  let provideAuth = true;
  const mockAuth = {
    version: 1,
    getStatus: () => ({ version: 1, state: unlocked ? 'unlocked' : 'locked', unlocked, expiresAt: unlocked ? Date.now() + 60000 : null }),
    listSshHosts: () => [
      { id: 's-pem', name: 'Prod PEM', host: '203.0.113.50', port: 2222, user: 'ubuntu', authMethods: ['key'], isDefault: true },
      { id: 's-file', name: 'File Key Box', host: '203.0.113.51', port: 22, user: 'root', authMethods: ['keyPath'] },
    ],
    listAccounts: () => [
      { id: 'a-hub', name: 'Main Hub', service: 'frp-hub', endpoint: 'https://203.0.113.50:8443', username: 'hubadmin', matchTier: 'exact-service' },
      { id: 'a-gen', name: 'Generic Login', service: 'generic', endpoint: '', username: 'ops', matchTier: 'generic-compatible' },
    ],
    resolveSshHost: async (id, meta) => {
      assert.equal(meta.consumer, 'dsh-frpdeck');
      assert.equal(meta.origin, 'ui');
      if (!unlocked) throw Object.assign(new Error('凭据中心已锁定'), { statusCode: 423, code: 'AUTH_LOCKED' });
      if (id === 's-pem') {
        return {
          id, host: '203.0.113.50', port: 2222, user: 'ubuntu',
          privateKey: '-----BEGIN KEY-----\nPEM_INLINE\n-----END KEY-----',
          passphrase: 'pem-passphrase',
          sudoPassword: 'vault-sudo-pass',
          insecureIgnoreHostKey: true,
        };
      }
      return { id, host: '203.0.113.51', port: 22, user: 'root', keyPath: keyFile, password: 'ssh-pw-fallback' };
    },
    resolveAccount: async (id, meta) => {
      assert.equal(meta.consumer, 'dsh-frpdeck');
      assert.equal(meta.origin, 'ui');
      if (!unlocked) throw Object.assign(new Error('凭据中心已锁定'), { statusCode: 423, code: 'AUTH_LOCKED' });
      if (id === 'a-hub') {
        return { id, name: 'Main Hub', service: 'frp-hub', endpoint: 'https://203.0.113.50:8443', username: 'hubadmin', password: 'hub-secret-password' };
      }
      return { id, name: 'Generic Login', service: 'generic', endpoint: '', username: 'ops', password: 'gen-secret-password' };
    },
  };

  let routeHandler = null;
  const ctx = {
    get(svc) {
      if (svc === 'webServer') {
        return { register(def) { routeHandler = def.handler; return () => { routeHandler = null; }; } };
      }
      if (svc === 'wgqAuth') return provideAuth ? mockAuth : undefined;
      return null;
    },
  };

  const bridge = new FrpdeckBridge(ctx, { dataDir: tmpDir, targetUrl: upstream.url });
  bridge.start();
  const proxyHost = await makeMockServer((req, res) => routeHandler(req, res));

  try {
    // 1. /meta exposes unlocked authHub with multi-SSH & multi-accounts, zero secrets
    const meta1 = await httpRequest(`${proxyHost.url}/api/frpdeck/meta`);
    assert.equal(meta1.status, 200);
    assert.equal(meta1.json.data.authHub.available, true);
    assert.equal(meta1.json.data.authHub.unlocked, true);
    assert.equal(meta1.json.data.authHub.sshHosts.length, 2);
    assert.equal(meta1.json.data.authHub.accounts.length, 2);

    // 2. Deploy server with sshProfileId (PEM key + passphrase + sudo) -> injected & sshProfileId stripped
    const deployRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/deploy/server`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sshProfileId: 's-pem', name: 'Aliyun', bindPort: 7000, async: true }),
    });
    assert.equal(deployRes.status, 200);
    assert.equal(received[0].url, '/api/v1/deploy/server');
    assert.equal(received[0].body.sshProfileId, undefined);
    assert.equal(received[0].body.host, '203.0.113.50');
    assert.equal(received[0].body.sshPort, 2222);
    assert.equal(received[0].body.sshUser, 'ubuntu');
    assert.match(received[0].body.sshKey, /PEM_INLINE/);
    assert.equal(received[0].body.sshKeyPass, 'pem-passphrase');
    assert.equal(received[0].body.sudoPassword, 'vault-sudo-pass');
    assert.equal(received[0].body.sshInsecure, true);

    // 3. Test SSH with keyPath-backed profile -> reads PEM file cleanly on Host side
    const testRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/deploy/test-ssh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sshProfileId: 's-file' }),
    });
    assert.equal(testRes.status, 200);
    assert.match(received[1].body.sshKey, /TEST_FILE_KEY_PEM/);
    assert.equal(received[1].body.sshPassword, 'ssh-pw-fallback');

    // 4. Hub login with accountProfileId (full URL endpoint) -> injects hubUrl/host/hubPort/username/password
    const hubRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/hub/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accountProfileId: 'a-hub', host: '', hubPort: 0 }),
    });
    assert.equal(hubRes.status, 200);
    assert.equal(received[2].body.accountProfileId, undefined);
    assert.equal(received[2].body.hubUrl, 'https://203.0.113.50:8443');
    assert.equal(received[2].body.host, '203.0.113.50');
    assert.equal(received[2].body.hubPort, 8443);
    assert.equal(received[2].body.username, 'hubadmin');
    assert.equal(received[2].body.password, 'hub-secret-password');

    // 5. Manual request without sshProfileId passes through unchanged
    const manualRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/deploy/uninstall`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: '1.2.3.4', sshPort: 22, sshUser: 'root', sshPassword: 'manual-pw' }),
    });
    assert.equal(manualRes.status, 200);
    assert.equal(received[3].body.host, '1.2.3.4');
    assert.equal(received[3].body.sshPassword, 'manual-pw');

    // 6. Locked vault -> 423 AUTH_LOCKED
    unlocked = false;
    const lockedRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/hub/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sshProfileId: 's-pem', username: 'u1', password: 'p1' }),
    });
    assert.equal(lockedRes.status, 423);
    assert.equal(lockedRes.json.code, 'AUTH_LOCKED');

    // 7. Uninstalled @wgq/dsh-auth -> /meta degrades cleanly and profileId returns 503
    provideAuth = false;
    const meta2 = await httpRequest(`${proxyHost.url}/api/frpdeck/meta`);
    assert.equal(meta2.json.data.authHub.available, false);
    const unavailRes = await httpRequest(`${proxyHost.url}/api/frpdeck/api/v1/deploy/test-ssh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sshProfileId: 's-pem' }),
    });
    assert.equal(unavailRes.status, 503);
    assert.equal(unavailRes.json.code, 'AUTH_UNAVAILABLE');
  } finally {
    bridge.dispose();
    await proxyHost.close();
    await upstream.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FrpdeckBridge persists custom port usage notes via /port-notes and rejects invalid keys', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'frpdeck-port-notes-'));
  let routeHandler = null;
  const ctx = {
    get(svc) {
      if (svc === 'webServer') {
        return { register(def) { routeHandler = def.handler; return () => { routeHandler = null; }; } };
      }
      return null;
    },
  };
  const bridge = new FrpdeckBridge(ctx, { dataDir: tmpDir, targetUrl: 'http://127.0.0.1:17500' });
  bridge.start();
  const proxyHost = await makeMockServer((req, res) => routeHandler(req, res));

  try {
    const emptyRes = await httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`);
    assert.equal(emptyRes.status, 200);
    assert.deepEqual(emptyRes.json.data, {});

    const saveRes = await httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'node_1', key: '18081', note: 'B860M Orca 远程 Runtime (→ 6768)' }),
    });
    assert.equal(saveRes.status, 200);
    assert.equal(saveRes.json.data.node_1['18081'], 'B860M Orca 远程 Runtime (→ 6768)');

    const stcpRes = await httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'node_1', key: 'stcp:wgq-ssh', note: 'B860M SSH 应急救生通道' }),
    });
    assert.equal(stcpRes.status, 200);
    assert.equal(stcpRes.json.data.node_1['stcp:wgq-ssh'], 'B860M SSH 应急救生通道');

    // Empty note removes the custom override cleanly
    const clearRes = await httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'node_1', key: '18081', note: '   ' }),
    });
    assert.equal(clearRes.status, 200);
    assert.equal(clearRes.json.data.node_1['18081'], undefined);
    assert.equal(clearRes.json.data.node_1['stcp:wgq-ssh'], 'B860M SSH 应急救生通道');

    // Sanitize newlines and verify concurrent saves leave no stray .tmp files
    const [r1, r2] = await Promise.all([
      httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope: 'node_1', key: '18082', note: '第一行\n第二行' }),
      }),
      httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope: 'node_1', key: 'infra:bind', note: '核心接入口' }),
      }),
    ]);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r1.json.data.node_1['18082'], '第一行 第二行');
    const strayTmp = fs.readdirSync(tmpDir).filter(f => f.endsWith('.tmp'));
    assert.deepEqual(strayTmp, []);

    // Reject prototype pollution / forbidden keys
    const badRes = await httpRequest(`${proxyHost.url}/api/frpdeck/port-notes`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: '__proto__', key: '18081', note: 'x' }),
    });
    assert.equal(badRes.status, 400);
    assert.equal(badRes.json.ok, false);
  } finally {
    bridge.dispose();
    await proxyHost.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
