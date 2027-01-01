import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { FrpdeckBridge } from '../lib/bridge.js';
import {
  RESCUE_CLIENT_PREFIX,
  RESCUE_SHARD_NAMESPACE,
  mergeRescueData,
  parseFrpcTomlStcp,
  readLocalFrpcToml,
} from '../lib/rescue.js';

function makeTempDir(prefix = 'frpdeck-rescue-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockAuthService(remoteShardMap) {
  let seq = 0;
  return {
    version: 1,
    getStatus() {
      return { version: 1, state: 'unlocked', unlocked: true, expiresAt: null };
    },
    listSshHosts() { return []; },
    listAccounts() { return []; },
    getShardChannelStatus() {
      return {
        ready: true,
        unlocked: true,
        configured: true,
        repoPrivateVerified: true,
        repoUrl: 'github://alice/dsh-vault',
        branch: 'main',
        githubLogin: 'alice',
        baseFilePath: 'vault.enc.json',
      };
    },
    async pullPluginShard(namespace) {
      const entry = remoteShardMap.get(namespace);
      if (!entry) {
        return { exists: false, sha: '', filePath: `dsh-${namespace}.enc.json`, namespace, revision: 0, updatedAt: null, data: null };
      }
      return {
        exists: true,
        sha: entry.sha,
        filePath: `dsh-${namespace}.enc.json`,
        namespace,
        revision: entry.revision,
        updatedAt: entry.updatedAt,
        data: structuredClone(entry.data),
      };
    },
    async pushPluginShard(namespace, data, options = {}) {
      const existing = remoteShardMap.get(namespace);
      if (existing && !options.force && options.expectedSha !== existing.sha) {
        const err = new Error('SHA 冲突');
        err.code = 'AUTH_GITHUB_CONFLICT';
        err.statusCode = 409;
        throw err;
      }
      seq += 1;
      const sha = `shard-sha-${seq}`;
      const rev = Number(options.revision || 1);
      remoteShardMap.set(namespace, {
        sha,
        revision: rev,
        updatedAt: new Date().toISOString(),
        data: structuredClone(data),
      });
      return { ok: true, sha, commitSha: `commit-${seq}`, branch: 'main', filePath: `dsh-${namespace}.enc.json` };
    },
  };
}

async function startMockFrpdeckDaemon() {
  const clients = new Map();
  let seq = 0;

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    const body = raw ? JSON.parse(raw) : {};
    const url = new URL(req.url, 'http://127.0.0.1');
    const p = url.pathname;

    const send = (code, data, ok = true, error = '') => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(ok ? { ok: true, data } : { ok: false, error }));
    };

    if (req.method === 'GET' && p === '/api/v1/health') {
      send(200, { status: 'ok' });
      return;
    }
    if (req.method === 'GET' && p === '/api/v1/clients') {
      send(200, [...clients.values()]);
      return;
    }
    if (req.method === 'POST' && p === '/api/v1/clients') {
      seq += 1;
      const id = `cli_${seq}`;
      const rec = {
        id,
        name: body.name,
        serverAddr: body.serverAddr,
        serverPort: body.serverPort,
        token: body.token || '',
        tlsEnable: Boolean(body.tlsEnable),
        proxies: body.proxies || [],
        visitors: body.visitors || [],
        autoStart: Boolean(body.autoStart),
        builtin: { running: false, pid: 0 },
        updatedAt: new Date().toISOString(),
      };
      clients.set(id, rec);
      send(200, rec);
      return;
    }

    const mAction = p.match(/^\/api\/v1\/clients\/([^/]+)\/(start|stop|toml)$/);
    if (mAction) {
      const cid = decodeURIComponent(mAction[1]);
      const act = mAction[2];
      const rec = clients.get(cid);
      if (!rec) { send(404, null, false, 'not found'); return; }
      if (act === 'start') {
        rec.builtin = { running: true, pid: 42000 + seq };
        send(200, rec);
        return;
      }
      if (act === 'stop') {
        rec.builtin = { running: false, pid: 0 };
        send(200, rec);
        return;
      }
      if (act === 'toml') {
        const lines = [
          `serverAddr = "${rec.serverAddr}"`,
          `serverPort = ${rec.serverPort}`,
          '[auth]',
          'method = "token"',
          `token = "${rec.token}"`,
        ];
        for (const px of rec.proxies || []) {
          lines.push(
            '[[proxies]]',
            `name = "${px.name}"`,
            `type = "${px.type}"`,
            `localIP = "${px.localIp || '127.0.0.1'}"`,
            `localPort = ${px.localPort || 22}`,
            ...(px.secretKey ? [`secretKey = "${px.secretKey}"`] : []),
          );
        }
        send(200, { toml: `${lines.join('\n')}\n` });
        return;
      }
    }

    const mItem = p.match(/^\/api\/v1\/clients\/([^/]+)$/);
    if (mItem) {
      const cid = decodeURIComponent(mItem[1]);
      const rec = clients.get(cid);
      if (!rec) { send(404, null, false, 'not found'); return; }
      if (req.method === 'DELETE') {
        clients.delete(cid);
        send(200, { deleted: cid });
        return;
      }
      if (req.method === 'GET') {
        send(200, rec);
        return;
      }
    }

    send(404, null, false, `unhandled ${req.method} ${p}`);
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    clients,
    close: () => new Promise(resolve => server.close(resolve)),
  };
}

function invokeBridge(bridge, method, urlPath, body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    const req = new http.IncomingMessage(null);
    req.method = method;
    req.url = `/api/frpdeck${urlPath}`;
    req.headers = payload
      ? { 'content-type': 'application/json', 'content-length': String(payload.length) }
      : {};
    let statusCode = 200;
    const outChunks = [];
    const res = {
      headersSent: false,
      writeHead(code) { statusCode = code; this.headersSent = true; },
      write(chunk) { outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))); },
      end(chunk) {
        if (chunk) outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        const text = Buffer.concat(outChunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ statusCode, text, json });
      },
      on() {},
    };
    bridge.handleHttp(req, res).catch(reject);
    if (payload) req.push(payload);
    req.push(null);
  });
}

test('parseFrpcTomlStcp extracts server info, auth.token, TLS, and only STCP proxies while ignoring comments', () => {
  const sample = `
serverAddr = "203.0.113.10" # production frps
serverPort = 7000

[auth]
method = "token"
token = "FrpsAuth#SecretToken99"

[transport.tls]
enable = true

[[proxies]]
name = "wgq-orca"
type = "tcp"
localIP = "127.0.0.1"
localPort = 6768
remotePort = 18081

[[proxies]]
name = "wgq-ssh"
type = "stcp"
localIP = "127.0.0.1"
localPort = 22
secretKey = "SuperSecretStcpKey#2026" # keep safe
`;
  const parsed = parseFrpcTomlStcp(sample);
  assert.equal(parsed.serverAddr, '203.0.113.10');
  assert.equal(parsed.serverPort, 7000);
  assert.equal(parsed.authToken, 'FrpsAuth#SecretToken99');
  assert.equal(parsed.tlsEnable, true);
  assert.equal(parsed.totalProxies, 2);
  assert.equal(parsed.stcpProxies.length, 1);
  assert.deepEqual(parsed.stcpProxies[0], {
    name: 'wgq-ssh',
    type: 'stcp',
    localIP: '127.0.0.1',
    localPort: 22,
    secretKey: 'SuperSecretStcpKey#2026',
  });
});

test('mergeRescueData merges newer edits per profile ID and honors deletion tombstones', () => {
  const local = {
    revision: 2,
    profiles: [
      { id: 'p1', serverAddr: '1.1.1.1', serverName: 'a', secretKey: 'new-local', updatedAt: '2026-12-31T12:00:00Z' },
      { id: 'p2', serverAddr: '2.2.2.2', serverName: 'b', secretKey: 'keep', updatedAt: '2026-12-31T10:00:00Z' },
    ],
    deletedIds: { p3: '2026-12-31T11:00:00Z' },
  };
  const remote = {
    revision: 3,
    profiles: [
      { id: 'p1', serverAddr: '1.1.1.1', serverName: 'a', secretKey: 'old-remote', updatedAt: '2026-12-31T09:00:00Z' },
      { id: 'p3', serverAddr: '3.3.3.3', serverName: 'c', secretKey: 'deleted', updatedAt: '2026-12-31T10:00:00Z' },
      { id: 'p4', serverAddr: '4.4.4.4', serverName: 'd', secretKey: 'from-remote', updatedAt: '2026-12-31T12:30:00Z' },
    ],
    deletedIds: {},
  };
  const merged = mergeRescueData(local, remote);
  assert.equal(merged.revision, 4);
  assert.equal(merged.profiles.length, 3);
  assert.equal(merged.profiles.find(x => x.id === 'p1').secretKey, 'new-local');
  assert.equal(merged.profiles.find(x => x.id === 'p3'), undefined);
  assert.equal(merged.profiles.find(x => x.id === 'p4').secretKey, 'from-remote');
});

test('End-to-end Rescue flow: sealed local store, wgqAuth shard sync across devices, temporary STCP Visitor lifecycle, and zero secret leaks', async () => {
  const dirA = makeTempDir('frp-rescue-a-');
  const dirB = makeTempDir('frp-rescue-b-');
  const remoteShards = new Map();
  const mockAuth = makeMockAuthService(remoteShards);
  const daemon = await startMockFrpdeckDaemon();

  const ctx = { get: name => (name === 'wgqAuth' ? mockAuth : null) };
  const bridgeA = new FrpdeckBridge(ctx, {
    dataDir: dirA,
    targetUrl: daemon.url,
    rescueProbePortFn: async () => ({ connected: true, banner: 'SSH-2.0-OpenSSH_9.6p1' }),
  });
  const bridgeB = new FrpdeckBridge(ctx, {
    dataDir: dirB,
    targetUrl: daemon.url,
    rescueProbePortFn: async () => ({ connected: true, banner: 'SSH-2.0-OpenSSH_9.6p1' }),
  });

  try {
    // 1. Device A imports local frpc.toml (dryRun first -> zero plaintext)
    const sampleToml = `
serverAddr = "203.0.113.10"
serverPort = 7000
[auth]
method = "token"
token = "FrpsSuperToken#XYZ"
[[proxies]]
name = "wgq-ssh"
type = "stcp"
localIP = "127.0.0.1"
localPort = 22
secretKey = "StcpRescueKey#1234567890"
`;
    const tomlFile = path.join(dirA, 'local-frpc.toml');
    fs.writeFileSync(tomlFile, sampleToml, { mode: 0o600 });

    const preview = await invokeBridge(bridgeA, 'POST', '/rescue/import-toml', {
      filePath: tomlFile,
      dryRun: true,
    });
    assert.equal(preview.statusCode, 200);
    assert.equal(preview.json.data.candidates.length, 1);
    assert.ok(!preview.text.includes('FrpsSuperToken#XYZ'));
    assert.ok(!preview.text.includes('StcpRescueKey#1234567890'));

    // 2. Actual import on Device A -> sealed on disk + auto-synced to wgqAuth shard
    const imported = await invokeBridge(bridgeA, 'POST', '/rescue/import-toml', {
      filePath: tomlFile,
      targetHostname: 'main-b860m',
      sshUser: 'wuguoqiang',
    });
    assert.equal(imported.statusCode, 200);
    assert.equal(imported.json.data.imported.length, 1);
    assert.equal(imported.json.data.sync.ok, true);
    assert.ok(!imported.text.includes('FrpsSuperToken#XYZ'));
    assert.ok(!imported.text.includes('StcpRescueKey#1234567890'));

    // Verify local sealed disk file contains ZERO plaintext
    const sealedRaw = fs.readFileSync(path.join(dirA, 'rescue-profiles.enc.json'), 'utf8');
    assert.ok(!sealedRaw.includes('FrpsSuperToken#XYZ'));
    assert.ok(!sealedRaw.includes('StcpRescueKey#1234567890'));
    assert.ok(remoteShards.has(RESCUE_SHARD_NAMESPACE));

    // 3. Device B (fresh machine) pulls encrypted shard from wgqAuth
    const syncedB = await invokeBridge(bridgeB, 'POST', '/rescue/sync', { mode: 'sync' });
    assert.equal(syncedB.statusCode, 200);
    assert.equal(syncedB.json.data.profiles.length, 1);
    const prof = syncedB.json.data.profiles[0];
    assert.equal(prof.serverName, 'wgq-ssh');
    assert.equal(prof.targetHostname, 'main-b860m');
    assert.ok(!syncedB.text.includes('FrpsSuperToken#XYZ'));
    assert.ok(!syncedB.text.includes('StcpRescueKey#1234567890'));

    // Add a regular non-rescue client in daemon to verify filtering
    await bridgeB.apiJSON('POST', '/api/v1/clients', {
      name: 'normal-client',
      serverAddr: '203.0.113.10',
      serverPort: 7000,
      token: 'NormalTok',
      proxies: [{ name: 'stcp-db', type: 'stcp', localPort: 5432, secretKey: 'ClientDbStcpKey#99' }],
    });

    // 4. Device B starts one-click temporary STCP Visitor
    const started = await invokeBridge(bridgeB, 'POST', `/rescue/profiles/${prof.id}/start`, {
      bindPort: 0,
      ttlMinutes: 30,
    });
    assert.equal(started.statusCode, 200);
    const sess = started.json.data.session;
    assert.equal(sess.running, true);
    assert.ok(sess.bindPort > 0);
    assert.ok(sess.sshCommand.includes(`-p ${sess.bindPort}`));
    assert.ok(sess.sshCommand.includes('HostKeyAlias=main-b860m'));
    assert.equal(sess.sshBanner, 'SSH-2.0-OpenSSH_9.6p1');
    assert.ok(!started.text.includes('FrpsSuperToken#XYZ'));
    assert.ok(!started.text.includes('StcpRescueKey#1234567890'));

    // 5. Regular /api/v1/clients proxy MUST hide __rescue_* clients and block direct /toml access
    const clientList = await invokeBridge(bridgeB, 'GET', '/api/v1/clients');
    assert.equal(clientList.statusCode, 200);
    assert.equal(clientList.json.data.length, 1);
    assert.equal(clientList.json.data[0].name, 'normal-client');
    assert.ok(!clientList.text.includes(RESCUE_CLIENT_PREFIX));
    assert.ok(!clientList.text.includes('StcpRescueKey#1234567890'));

    const blockedToml = await invokeBridge(bridgeB, 'GET', `/api/v1/clients/${sess.clientId}/toml`);
    assert.equal(blockedToml.statusCode, 403);
    assert.equal(blockedToml.json.code, 'RESCUE_CLIENT_PROTECTED');

    // 6. Export offline TOML requires explicit confirmExport: true
    const deniedExp = await invokeBridge(bridgeB, 'POST', `/rescue/profiles/${prof.id}/export-toml`, {});
    assert.equal(deniedExp.statusCode, 400);
    const okExp = await invokeBridge(bridgeB, 'POST', `/rescue/profiles/${prof.id}/export-toml`, { confirmExport: true });
    assert.equal(okExp.statusCode, 200);
    assert.ok(okExp.json.data.toml.includes('StcpRescueKey#1234567890'));
    assert.ok(okExp.json.data.toml.includes('type = "stcp"'));

    // 7. Stopping rescue session stops AND deletes temporary client from frpdeck
    const stopped = await invokeBridge(bridgeB, 'POST', `/rescue/profiles/${prof.id}/stop`);
    assert.equal(stopped.statusCode, 200);
    assert.equal(stopped.json.data.stopped, true);
    assert.equal(daemon.clients.has(sess.clientId), false);

    // 8. Import STCP tunnel directly from an existing frpdeck client
    const normalId = [...daemon.clients.values()].find(c => c.name === 'normal-client').id;
    const impCli = await invokeBridge(bridgeB, 'POST', '/rescue/import-client', {
      clientId: normalId,
      targetHostname: 'db-host',
      sshUser: 'ops',
    });
    assert.equal(impCli.statusCode, 200);
    assert.equal(impCli.json.data.imported[0].serverName, 'stcp-db');
    assert.ok(!impCli.text.includes('ClientDbStcpKey#99'));
  } finally {
    bridgeA.dispose();
    bridgeB.dispose();
    await daemon.close();
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('Security & concurrency regression: blocks rescue client bypass by name or pre-reconcile ID, deduplicates concurrent starts, honors tombstones on pull, awaits expired TTL stop, and restricts sudo path ext', async () => {
  const dirA = makeTempDir('frp-rescue-sec-a-');
  const dirFresh = makeTempDir('frp-rescue-sec-fresh-');
  const remoteShards = new Map();
  const mockAuth = makeMockAuthService(remoteShards);
  const daemon = await startMockFrpdeckDaemon();

  const ctx = { get: name => (name === 'wgqAuth' ? mockAuth : null) };
  const bridgeA = new FrpdeckBridge(ctx, {
    dataDir: dirA,
    targetUrl: daemon.url,
    rescueProbePortFn: async () => {
      await new Promise(r => setTimeout(r, 40));
      return { connected: true, banner: 'SSH-2.0-OpenSSH_9.6p1' };
    },
  });
  const bridgeFresh = new FrpdeckBridge(ctx, {
    dataDir: dirFresh,
    targetUrl: daemon.url,
    rescueProbePortFn: async () => ({ connected: true, banner: 'SSH-2.0-OpenSSH_9.6p1' }),
  });

  try {
    const created = await invokeBridge(bridgeA, 'POST', '/rescue/profiles', {
      name: 'Sec Test',
      targetHostname: 'sec-host',
      sshUser: 'ops',
      serverAddr: '203.0.113.10',
      serverPort: 7000,
      authToken: 'TokSec#111',
      serverName: 'wgq-ssh',
      secretKey: 'KeySec#222',
    });
    assert.equal(created.statusCode, 201);
    const profId = created.json.data.profile.id;

    // 1. Concurrent startSession calls must NOT spawn duplicate clients
    const [s1, s2] = await Promise.all([
      invokeBridge(bridgeA, 'POST', `/rescue/profiles/${profId}/start`, { bindPort: 0, ttlMinutes: 30 }),
      invokeBridge(bridgeA, 'POST', `/rescue/profiles/${profId}/start`, { bindPort: 0, ttlMinutes: 30 }),
    ]);
    assert.equal(s1.statusCode, 200);
    assert.equal(s2.statusCode, 200);
    assert.equal(daemon.clients.size, 1);
    const rescueClientId = s1.json.data.session.clientId;
    const rescueClientName = `${RESCUE_CLIENT_PREFIX}${profId}`;

    // 2. Bypass by client NAME (__rescue_<id>) MUST be blocked with 403
    const byName = await invokeBridge(bridgeA, 'GET', `/api/v1/clients/${encodeURIComponent(rescueClientName)}/toml`);
    assert.equal(byName.statusCode, 403);
    assert.equal(byName.json.code, 'RESCUE_CLIENT_PROTECTED');

    // 3. Brand-new bridge instance (simulating DSH restart before /rescue/status) MUST still block by ID
    const byIdFresh = await invokeBridge(bridgeFresh, 'GET', `/api/v1/clients/${encodeURIComponent(rescueClientId)}/toml`);
    assert.equal(byIdFresh.statusCode, 403);
    assert.equal(byIdFresh.json.code, 'RESCUE_CLIENT_PROTECTED');

    // 4. Expired session in reconcileActiveSessions is awaited before GET /rescue/status responds
    bridgeA.rescue._sessions.get(profId).expiresAt = new Date(Date.now() - 10_000).toISOString();
    const stAfterExp = await invokeBridge(bridgeA, 'GET', '/rescue/status');
    assert.equal(stAfterExp.statusCode, 200);
    assert.equal(stAfterExp.json.data.activeSessions.length, 0);
    assert.equal(daemon.clients.has(rescueClientId), false);

    // 5. Deleting last profile locally and pulling must NOT resurrect deleted profile
    const remoteBeforeDelete = structuredClone(remoteShards.get(RESCUE_SHARD_NAMESPACE));
    const delRes = await invokeBridge(bridgeA, 'DELETE', `/rescue/profiles/${profId}`);
    assert.equal(delRes.statusCode, 200);
    // Simulate stale remote shard still having the deleted item
    remoteShards.set(RESCUE_SHARD_NAMESPACE, remoteBeforeDelete);
    const pullRes = await invokeBridge(bridgeA, 'POST', '/rescue/sync', { mode: 'pull' });
    assert.equal(pullRes.statusCode, 200);
    assert.equal(pullRes.json.data.profiles.length, 0);

    // 6. sudo fallback refuses non-.toml/.ini files (when running as non-root)
    if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
      const blockedFile = path.join(dirA, 'secret.txt');
      fs.writeFileSync(blockedFile, 'nope', { mode: 0o000 });
      try {
        await assert.rejects(
          () => readLocalFrpcToml(blockedFile, { sudoPassword: '' }),
          err => err.code === 'RESCUE_FORBIDDEN_SUDO_PATH',
        );
      } finally {
        fs.chmodSync(blockedFile, 0o600);
      }
    }
  } finally {
    bridgeA.dispose();
    bridgeFresh.dispose();
    await daemon.close();
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirFresh, { recursive: true, force: true });
  }
});
