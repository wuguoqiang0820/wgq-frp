(() => {
  'use strict';

  const state = {
    nodes: [],
    clients: [],
    backups: [],
    embedded: null,
    selectedNodeId: null,
    selectedOverview: null,
    portFilter: 'all',
    portQuery: '',
    configLoadedNodeId: null,
    lastDeployResult: null,
    authInitialized: false,
  };

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------- Theme Toggle (light / dark, persisted) ----------
  function initTheme() {
    const saved = localStorage.getItem('frpdeck_theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    }
    const updateLabel = () => {
      const btn = $('#btn-theme-toggle');
      if (!btn) return;
      const cur = document.documentElement.dataset.theme;
      const dark = cur ? cur === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches;
      btn.textContent = dark ? '浅色' : '深色';
    };
    updateLabel();
    $('#btn-theme-toggle')?.addEventListener('click', () => {
      const cur = document.documentElement.dataset.theme;
      const dark = cur ? cur === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches;
      const next = dark ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      localStorage.setItem('frpdeck_theme', next);
      updateLabel();
    });
  }
  initTheme();

  function renderHeroSummary() {
    const nodesVal = $('#hero-nodes-val');
    const nodesSub = $('#hero-nodes-sub');
    const clientsVal = $('#hero-clients-val');
    const clientsSub = $('#hero-clients-sub');
    const backupsVal = $('#hero-backups-val');
    const svcSub = $('#hero-service-sub');

    const loggedInNodes = state.nodes.filter((n) => !n.hubEnabled || n.hubLoggedIn).length;
    const runningClients = state.clients.filter((c) => c.builtin && c.builtin.running).length;
    const totalProxies = state.clients.reduce((acc, c) => acc + ((c.proxies || []).length), 0);

    if (nodesVal) nodesVal.textContent = String(state.nodes.length);
    if (nodesSub) nodesSub.textContent = `${loggedInNodes} 个已接入`;
    if (clientsVal) clientsVal.textContent = `${runningClients} / ${state.clients.length}`;
    if (clientsSub) clientsSub.textContent = `共 ${totalProxies} 条穿透规则`;
    if (backupsVal) backupsVal.textContent = String(state.backups.length);
    if (svcSub) {
      const host = window.location.host || '127.0.0.1:17500';
      svcSub.textContent = state.embedded && state.embedded.frpVersion
        ? `${host} · 内置 v${state.embedded.frpVersion}`
        : host;
    }
  }

  function parseAllowPorts(raw) {
    const str = String(raw || '').trim();
    if (!str) return { raw: '', unrestricted: true, items: [], totalPorts: 0 };
    const seen = new Set();
    const items = [];
    for (const part of str.split(/[,;\s]+/)) {
      const tok = part.trim();
      if (!tok || seen.has(tok)) continue;
      seen.add(tok);
      const rm = tok.match(/^(\d+)\s*-\s*(\d+)$/);
      if (rm) {
        const a = Number(rm[1]);
        const b = Number(rm[2]);
        const start = Math.min(a, b);
        const end = Math.max(a, b);
        items.push({ raw: `${start}-${end}`, start, end, count: end - start + 1, isRange: start !== end });
        continue;
      }
      const sm = tok.match(/^(\d+)$/);
      if (sm) {
        const n = Number(sm[1]);
        items.push({ raw: String(n), start: n, end: n, count: 1, isRange: false });
        continue;
      }
      items.push({ raw: tok, start: NaN, end: NaN, count: 1, isRange: false });
    }
    items.sort((a, b) => {
      if (Number.isNaN(a.start) && Number.isNaN(b.start)) return a.raw.localeCompare(b.raw);
      if (Number.isNaN(a.start)) return 1;
      if (Number.isNaN(b.start)) return -1;
      return a.start - b.start || a.end - b.end;
    });
    const totalPorts = items.reduce((acc, it) => acc + it.count, 0);
    return { raw: str, unrestricted: items.length === 0, items, totalPorts };
  }

  function buildPortRows(parsed, usedMap) {
    const usedEntries = Object.entries(usedMap || {})
      .map(([p, name]) => ({ port: Number(p), portStr: String(p), name: String(name || '') }))
      .sort((a, b) => a.port - b.port);
    const rows = [];
    const covered = new Set();

    if (parsed.unrestricted) {
      for (const u of usedEntries) {
        rows.push({
          kind: 'port', port: u.port, label: `:${u.portStr}`, copyPort: u.portStr,
          status: 'used', usedBy: u.name, count: 1, searchText: `${u.portStr} ${u.name}`.toLowerCase(),
        });
      }
      return rows;
    }

    const canExpandAll = parsed.totalPorts <= 256;
    const seenPorts = new Set();

    for (const item of parsed.items) {
      if (Number.isNaN(item.start)) {
        rows.push({
          kind: 'raw', label: item.raw, copyPort: item.raw,
          status: 'free', usedBy: '', count: 1, searchText: item.raw.toLowerCase(),
        });
        continue;
      }
      if (!item.isRange || (canExpandAll && item.count <= 32)) {
        for (let p = item.start; p <= item.end; p += 1) {
          if (seenPorts.has(p)) continue;
          seenPorts.add(p);
          const ps = String(p);
          const usedBy = (usedMap && usedMap[ps]) || '';
          if (usedBy) covered.add(ps);
          rows.push({
            kind: 'port', port: p, label: `:${ps}`, copyPort: ps,
            status: usedBy ? 'used' : 'free', usedBy, count: 1, searchText: `${ps} ${usedBy}`.toLowerCase(),
          });
        }
      } else {
        const inRangeUsed = usedEntries.filter((u) => u.port >= item.start && u.port <= item.end);
        for (const u of inRangeUsed) covered.add(u.portStr);
        rows.push({
          kind: 'range', start: item.start, end: item.end,
          label: `${item.start} – ${item.end}`, copyPort: `${item.start}-${item.end}`,
          status: inRangeUsed.length ? 'used' : 'free', usedEntries: inRangeUsed,
          count: item.count, searchText: `${item.start}-${item.end} ${inRangeUsed.map((u) => `${u.portStr} ${u.name}`).join(' ')}`.toLowerCase(),
        });
      }
    }

    for (const u of usedEntries) {
      if (covered.has(u.portStr)) continue;
      rows.push({
        kind: 'port', port: u.port, label: `:${u.portStr}`, copyPort: u.portStr,
        status: 'used', usedBy: u.name, extra: true, count: 1, searchText: `${u.portStr} ${u.name}`.toLowerCase(),
      });
    }
    return rows;
  }

  function renderAllowPortsChipsHTML(raw, maxChips = 2) {
    const parsed = parseAllowPorts(raw);
    if (parsed.unrestricted) return `<span class="kv-value">不限制</span>`;
    const shown = parsed.items.slice(0, maxChips);
    const rest = parsed.items.length - shown.length;
    return `<div class="port-chips" title="${esc(parsed.raw)}">${shown.map((it) => `<span class="port-chip">${esc(it.raw)}</span>`).join('')}${rest > 0 ? `<span class="port-chip is-more">+${rest}</span>` : ''}</div>`;
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(n) {
    n = Number(n || 0);
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(1) + ' ' + units[i];
  }

  function toast(msg, kind = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $('#toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (opts.body !== undefined && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, { credentials: 'same-origin', ...opts, headers });
    const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    if (res.status === 401 && !path.startsWith('/api/v1/auth/')) {
      showAuthGate(true);
      throw new Error(data.error || '请重新登录');
    }
    if (!res.ok || data.ok === false) {
      const e = new Error(data.error || `请求失败 (${res.status})`);
      e.details = data.details; // structured payload of the failure, e.g. details.scan
      e.code = data.code; // why it failed, where the API says in a word (server_exists, key_passphrase_wrong ...)
      throw e;
    }
    return data.data;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制到剪贴板', 'ok');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast('已复制到剪贴板', 'ok');
    }
  }

  // ---------- Auth ----------
  function showAuthGate(initialized) {
    state.authInitialized = initialized;
    $('#app-shell').classList.add('hidden');
    $('#auth-gate').classList.remove('hidden');
    $('#auth-error').classList.add('hidden');
    $('#auth-password').value = '';
    $('#auth-confirm').value = '';
    if (initialized) {
      $('#auth-title').textContent = '管理员登录';
      $('#auth-subtitle').textContent = '输入管理员密码以管理 FRP 服务端、本地凭证与穿透隧道。';
      $('#auth-confirm-wrap').classList.add('hidden');
      $('#auth-submit').textContent = '登录';
    } else {
      $('#auth-title').textContent = '首次使用 · 设置管理员密码';
      $('#auth-subtitle').textContent = '设置本地管理员密码，用于保护加密保存的 SSH 凭证与 FRP Token。';
      $('#auth-confirm-wrap').classList.remove('hidden');
      $('#auth-submit').textContent = '初始化并进入控制台';
    }
  }

  async function enterApp() {
    $('#auth-gate').classList.add('hidden');
    $('#app-shell').classList.remove('hidden');
    await Promise.all([loadHealth(), loadNodes(), loadClients(), loadSettings(), loadBackups()]);
    renderHeroSummary();
  }

  $('#btn-global-refresh')?.addEventListener('click', async () => {
    await Promise.all([loadHealth(), loadNodes(), loadClients(), loadBackups()]);
    if (state.selectedNodeId) await openNodeDetail(state.selectedNodeId);
    renderHeroSummary();
    toast('已刷新状态', 'ok');
  });

  async function loadHealth() {
    try {
      const h = await api('/api/v1/health');
      state.embedded = h.embedded || null;
      const inp = $('#deploy-frp-version');
      if (inp && state.embedded && state.embedded.frpVersion && (state.embedded.frps || []).length) {
        inp.placeholder = `内置 v${state.embedded.frpVersion}（${state.embedded.frps.join(', ')}，无需临时下载）`;
      }
      applyDeployTarget();
      renderHeroSummary();
    } catch {}
  }

  $('#auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('#auth-password').value;
    const errEl = $('#auth-error');
    errEl.classList.add('hidden');
    if (!state.authInitialized) {
      if (pass !== $('#auth-confirm').value) {
        errEl.textContent = '两次输入的密码不一致';
        errEl.classList.remove('hidden');
        return;
      }
    }
    try {
      const url = state.authInitialized ? '/api/v1/auth/login' : '/api/v1/auth/setup';
      await api(url, { method: 'POST', body: { password: pass } });
      await enterApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });

  $('#btn-logout').addEventListener('click', async () => {
    await api('/api/v1/auth/logout', { method: 'POST' }).catch(() => {});
    showAuthGate(true);
  });

  // ---------- Navigation & Modals ----------
  function switchView(name) {
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
    $$('.view').forEach((v) => v.classList.toggle('hidden', v.id !== `view-${name}`));
    if (name === 'nodes') loadNodes();
    if (name === 'deploy') loadBackups();
    if (name === 'clients') loadClients();
    if (name === 'settings') loadSettings();
  }

  $$('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
  $$('[data-jump]').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.jump)));

  function openModal(id) { $(id).classList.remove('hidden'); }
  function closeModals() { $$('.modal').forEach((m) => m.classList.add('hidden')); }
  $$('[data-close-modal]').forEach((b) => b.addEventListener('click', closeModals));
  $$('.modal').forEach((m) => m.addEventListener('click', (e) => { if (e.target === m) closeModals(); }));

  function showViewer(title, text, isHtml = false) {
    $('#viewer-title').textContent = title;
    const body = $('#viewer-body');
    if (isHtml) {
      body.innerHTML = text;
      $('#viewer-copy').classList.add('hidden');
    } else {
      body.innerHTML = `<pre class="console console-tall">${esc(text)}</pre>`;
      $('#viewer-copy').classList.remove('hidden');
      $('#viewer-copy').onclick = () => copyText(text);
    }
    openModal('#modal-viewer');
  }

  // ---------- private key (.pem) ----------
  // A key field holds one private key, picked as a file or pasted as text; asks
  // for the passphrase when the key is encrypted; and says what the key is once
  // frpdeck has looked at it. frpdeck answers with the type and fingerprint of
  // the key, never with the key.
  async function inspectKey(key, passphrase) {
    try {
      return { ok: true, info: await api('/api/v1/ssh/key-info', { method: 'POST', body: { key, passphrase } }) };
    } catch (err) {
      return { ok: false, code: err.code, error: err.message, info: (err.details && err.details.info) || {} };
    }
  }

  function initKeyField(root) {
    const area = root.querySelector('textarea[name="sshKey"]');
    const file = root.querySelector('input[type="file"]');
    const pass = root.querySelector('input[name="sshKeyPass"]');
    const preview = root.querySelector('.key-preview');
    // A key field only shows its passphrase box for an encrypted key, unless
    // it edits a node that may already have a passphrase to keep.
    const passOnDemand = pass.classList.contains('key-pass');
    let timer = null;
    let seq = 0;
    // A file picker hands over a whole file, so even text without a PEM header
    // (a PuTTY .ppk, an ssh.com key, a DER file) is worth asking about. Text
    // typed into the box may still be half a key: leave that alone.
    let fromFile = false;

    const needPass = (needed) => { if (passOnDemand) pass.classList.toggle('hidden', !needed); };
    const show = (cls, html) => {
      preview.className = `key-preview ${cls}`;
      preview.innerHTML = html;
    };
    const clear = () => {
      preview.classList.add('hidden');
      preview.innerHTML = '';
      needPass(false);
    };
    const fingerprint = (fp) => (fp ? `<br>指纹 <span class="mono">${esc(fp)}</span>` : '');

    const ask = async () => {
      const mine = ++seq;
      const key = area.value.trim();
      if (!key) { clear(); return; }
      // Text that is still being typed is left alone. A whole line that is no
      // key, such as a public key pasted by mistake, is reported as that.
      if (!fromFile && !key.includes('-----BEGIN') && (key.includes('\n') || key.length < 40)) { clear(); return; }
      const waiting = setTimeout(() => show('is-muted', '正在识别私钥...'), 150);
      const res = await inspectKey(key, pass.value);
      clearTimeout(waiting);
      if (mine !== seq) return; // the key was edited while frpdeck looked at it
      const info = res.info || {};
      if (res.ok) {
        needPass(info.encrypted);
        const chosen = file.files && file.files[0] ? file.files[0].name : '';
        const pub = info.publicKey || '';
        show('is-ok', `✓ <b>${esc(info.label)}</b> · ${esc(info.formatLabel)} · ${info.encrypted ? '已加密，口令正确' : '未加密'}` +
          (chosen ? ` · 来自 ${esc(chosen)}` : '') + (info.comment ? ` · ${esc(info.comment)}` : '') + fingerprint(info.fingerprint) +
          (pub ? `<div class="key-pub">公钥 <span class="mono">${esc(pub.slice(0, 48))}…</span> ` +
            `<button type="button" class="btn btn-ghost btn-xs" data-copy-pub>复制公钥</button></div>` : ''));
        const copy = preview.querySelector('[data-copy-pub]');
        if (copy) copy.addEventListener('click', () => copyText(pub));
      } else if (res.code === 'key_passphrase_required') {
        needPass(true);
        show('is-warn', `⚠ ${esc(info.fingerprint ? `${info.label}（${info.formatLabel}）` : `${info.formatLabel} 格式的私钥`)} 已加密，请填写私钥口令 (passphrase)` +
          fingerprint(info.fingerprint));
      } else if (res.code === 'key_passphrase_wrong') {
        needPass(true);
        show('is-err', '✗ 私钥口令错误，请重新输入');
      } else {
        needPass(false);
        show('is-err', `✗ ${esc(res.error)}`);
      }
    };

    const soon = (ms) => { clearTimeout(timer); timer = setTimeout(ask, ms); };
    area.addEventListener('input', () => { fromFile = false; soon(400); });
    pass.addEventListener('input', () => soon(250));
    file.addEventListener('change', async () => {
      const chosen = file.files && file.files[0];
      if (!chosen) return;
      if (chosen.size > 256 * 1024) {
        toast('这个文件太大，不是私钥文件（私钥一般只有几 KB）', 'err');
        file.value = '';
        return;
      }
      area.value = (await chosen.text()).trim();
      fromFile = true;
      ask();
    });
    // A form reset empties the key; it does so after the event, so look after it.
    const form = root.closest('form');
    if (form) form.addEventListener('reset', () => setTimeout(ask, 0));
    ask();
  }

  $$('[data-key-field]').forEach(initKeyField);

  // ---------- Nodes ----------
  async function loadNodes() {
    try {
      state.nodes = await api('/api/v1/nodes');
      $('#nav-node-count').textContent = state.nodes.length;
      renderNodes();
      renderHeroSummary();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  // What a node logs in with over SSH, as the stored record says.
  const SSH_LOGIN = { key: '私钥', password: '密码', 'key+password': '私钥+密码' };

  // nodeVia says how a node's service is operated: locally, over SSH with the
  // stored login, or not at all.
  function nodeVia(n) {
    if (n.hubEnabled) {
      if (n.hubLoggedIn) {
        return n.hubRole === 'admin' ? `Hub 管理员 · ${n.hubUsername}` : `Hub 用户 · ${n.hubUsername}`;
      }
      return 'Hub · 待注册/登录';
    }
    if (n.local) return '本机 + API';
    if (!n.hasSsh) return 'Dashboard';
    return SSH_LOGIN[n.sshAuth] ? `SSH ${SSH_LOGIN[n.sshAuth]} + API` : 'SSH + API';
  }

  function nodeBadgeClass(n) {
    if (n.hubEnabled) {
      if (!n.hubLoggedIn) return 'badge-warn';
      return n.hubRole === 'admin' ? 'badge-ok' : 'badge-info';
    }
    return n.hasSsh ? 'badge-info' : 'badge-subtle';
  }

  // sshVia says, for the ops tab, how the machine of a node is reached and
  // with which key.
  function sshVia(n) {
    if (n.hubEnabled) {
      return `通过远程 Hub HTTPS 控制面运维（无需 SSH，当前管理员账号：${n.hubUsername || '-'}）；卸载回收仍需通过 SSH 单独确认。`;
    }
    if (n.local) return 'frps 就在本机：运维命令直接执行，不经过 SSH。';
    const who = `${n.sshUser || 'root'}@${n.host}:${n.sshPort || 22}`;
    if (!n.hasSsh) return `没有保存 SSH 凭证：运维时用本机 ssh-agent 和 ~/.ssh 下的默认密钥连接 ${who}。`;
    const ki = n.sshKeyInfo || {};
    const how = n.sshAuth.includes('key') && ki.format
      ? `私钥 ${ki.label || ''}（${ki.formatLabel || ''}${ki.encrypted ? '，已加密' : '，未加密'}${ki.fingerprint ? '，' + ki.fingerprint : ''}）${n.sshAuth === 'key+password' ? '，被拒时再用密码' : ''}`
      : (n.sshAuth === 'password' ? '密码' : '本机 ssh-agent');
    return `通过 SSH 连接 ${who}，使用${how}。`;
  }

  function selectedNode() {
    return state.nodes.find((n) => n.id === state.selectedNodeId) || {};
  }

  function renderNodes() {
    const grid = $('#nodes-grid');
    $('#nodes-empty').classList.toggle('hidden', state.nodes.length > 0);
    grid.innerHTML = state.nodes.map((n) => {
      const mgmtLine = n.hubEnabled
        ? `<div class="kv-item"><span class="kv-label">Hub 管理口</span><span class="kv-value">:${n.hubPort || 7500} (${esc(n.hubLoggedIn ? n.hubUsername : '未登录')})</span></div>`
        : `<div class="kv-item"><span class="kv-label">Dashboard</span><span class="kv-value">:${n.dashboardPort} (${esc(n.dashboardUser)})</span></div>`;
      const parsedPorts = parseAllowPorts(n.allowPorts);
      const portLabel = parsedPorts.unrestricted ? '允许端口' : `允许端口 (${parsedPorts.totalPorts})`;
      const dotCls = n.hubEnabled ? (!n.hubLoggedIn ? 'is-warn' : (n.hubRole === 'admin' ? 'is-ok' : 'is-info')) : 'is-info';
      const primaryBtns = n.hubEnabled && !n.hubLoggedIn
        ? `<button class="btn btn-primary btn-sm" data-hub-reg-node="${esc(n.id)}">SSH 注册</button>
           <button class="btn btn-secondary btn-sm" data-hub-login-node="${esc(n.id)}">账密登录</button>
           <button class="btn btn-ghost btn-sm" data-ssh-uninst-node="${esc(n.id)}">SSH 卸载</button>`
        : `<button class="btn btn-primary btn-sm" data-open-node="${esc(n.id)}">${state.selectedNodeId === n.id ? '已展开' : '进入管理'}</button>
           ${!n.local ? `<button class="btn btn-ghost btn-sm" data-ssh-uninst-node="${esc(n.id)}">SSH 卸载</button>` : ''}`;
      return `
      <div class="card node-card ${state.selectedNodeId === n.id ? 'selected' : ''}" data-node-id="${esc(n.id)}">
        <div class="card-head">
          <div style="min-width:0">
            <div class="row-gap" style="gap:6px"><span class="dot-sm ${dotCls}"></span><strong class="node-title">${esc(n.name)}</strong></div>
            <div class="muted mono" style="font-size:12px;margin-top:2px">${esc(n.host)}:${n.bindPort}</div>
          </div>
          <span class="badge ${nodeBadgeClass(n)}">${esc(nodeVia(n))}</span>
        </div>
        <div class="kv-grid">
          ${mgmtLine}
          <div class="kv-item"><span class="kv-label">${portLabel}</span>${renderAllowPortsChipsHTML(n.allowPorts, 2)}</div>
        </div>
        <div class="node-foot">
          <div class="actions">${primaryBtns}</div>
          <button class="btn btn-ghost btn-sm" data-del-node="${esc(n.id)}">移除</button>
        </div>
      </div>`;
    }).join('');

    $$('[data-open-node]', grid).forEach((b) =>
      b.addEventListener('click', (e) => { e.stopPropagation(); openNodeDetail(b.dataset.openNode); })
    );
    $$('[data-hub-reg-node]', grid).forEach((b) =>
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        const n = state.nodes.find((x) => x.id === b.dataset.hubRegNode);
        if (n) openHubRegisterModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', name: n.name, role: 'admin' });
      })
    );
    $$('[data-hub-login-node]', grid).forEach((b) =>
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        const n = state.nodes.find((x) => x.id === b.dataset.hubLoginNode);
        if (n) openHubLoginModal({ nodeId: n.id, host: n.host, hubPort: n.hubPort || 7500, name: n.name, certFingerprint: n.hubCertFingerprint || '' });
      })
    );
    $$('[data-ssh-uninst-node]', grid).forEach((b) =>
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        const n = state.nodes.find((x) => x.id === b.dataset.sshUninstNode);
        if (n) openSSHUninstallModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', serviceName: n.serviceName || '' });
      })
    );
    $$('.node-card', grid).forEach((c) =>
      c.addEventListener('click', () => openNodeDetail(c.dataset.nodeId))
    );
    $$('[data-del-node]', grid).forEach((b) =>
      b.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (!confirm('仅从本地管理器移除该节点记录（不会卸载机器上的 frps）。确认移除？')) return;
        try {
          await api(`/api/v1/nodes/${encodeURIComponent(b.dataset.delNode)}`, { method: 'DELETE' });
          if (state.selectedNodeId === b.dataset.delNode) {
            state.selectedNodeId = null;
            $('#node-detail').classList.add('hidden');
          }
          toast('节点记录已移除', 'ok');
          loadNodes();
        } catch (err) { toast(err.message, 'err'); }
      })
    );
  }

  function renderNodePortsTab() {
    const ov = state.selectedOverview;
    if (!ov) return;
    const n = ov.node || {};
    const info = ov.serverInfo || {};
    const usedPortsMap = ov.usedPorts || {};
    const usedPorts = Object.keys(usedPortsMap).sort((a, b) => Number(a) - Number(b));
    const allowPortsRaw = info.allowPortsStr || n.allowPorts || '';
    const parsed = parseAllowPorts(allowPortsRaw);
    const rows = buildPortRows(parsed, usedPortsMap);

    const unr = $('#nd-ports-unrestricted');
    if (unr) {
      unr.classList.toggle('hidden', !parsed.unrestricted);
      if (parsed.unrestricted) {
        unr.textContent = `当前服务端未限制 allowPorts（所有未被系统占用的端口均可用于映射）；当前已占用 ${usedPorts.length} 个端口。`;
      }
    }
    const copyAllBtn = $('#nd-copy-all-ports');
    if (copyAllBtn) {
      copyAllBtn.classList.toggle('hidden', !allowPortsRaw);
      copyAllBtn.onclick = () => copyText(allowPortsRaw);
    }

    const usedCount = rows.filter((r) => r.status === 'used').length;
    const freeCount = rows.filter((r) => r.status === 'free').length;
    $$('#nd-port-filters [data-port-filter]').forEach((btn) => {
      const f = btn.dataset.portFilter;
      btn.classList.toggle('is-active', state.portFilter === f);
      if (f === 'all') btn.textContent = `全部 (${rows.length})`;
      if (f === 'used') btn.textContent = `已占用 (${usedCount})`;
      if (f === 'free') btn.textContent = `空闲 (${freeCount})`;
    });

    const q = state.portQuery.trim().toLowerCase();
    const filtered = rows.filter((r) => {
      if (state.portFilter === 'used' && r.status !== 'used') return false;
      if (state.portFilter === 'free' && r.status !== 'free') return false;
      if (q && !r.searchText.includes(q)) return false;
      return true;
    });

    const tb = $('#nd-ports-tbody');
    if (!tb) return;
    tb.innerHTML = filtered.length ? filtered.map((r) => {
      const labelHtml = r.kind === 'range'
        ? `${esc(r.label)} <span class="muted" style="font-weight:400;margin-left:4px">(${r.count.toLocaleString()} 个)</span>`
        : `${esc(r.label)}${r.extra ? ' <span class="badge badge-warn" style="margin-left:4px">范围外</span>' : ''}`;
      const statusHtml = r.kind === 'range'
        ? `<span class="badge ${r.usedEntries.length ? 'badge-info' : 'badge-subtle'}">${r.usedEntries.length ? `已用 ${r.usedEntries.length} / ${r.count.toLocaleString()}` : '全部空闲'}</span>`
        : `<span class="badge ${r.status === 'used' ? 'badge-ok' : 'badge-subtle'}"><span class="dot-sm ${r.status === 'used' ? 'is-ok' : 'is-subtle'}"></span>${r.status === 'used' ? '已占用' : '空闲'}</span>`;
      const usedHtml = r.kind === 'range'
        ? (r.usedEntries.length
          ? `<div class="port-chips">${r.usedEntries.slice(0, 6).map((u) => `<span class="port-chip">:${esc(u.portStr)} ${esc(u.name)}</span>`).join('')}${r.usedEntries.length > 6 ? `<span class="port-chip is-more">+${r.usedEntries.length - 6}</span>` : ''}</div>`
          : `<span class="muted">-</span>`)
        : (r.usedBy ? esc(r.usedBy) : `<span class="muted">-</span>`);
      const actHtml = r.kind === 'port'
        ? `<div class="actions">
            <button type="button" class="btn btn-ghost btn-xs" data-copy-val="${esc(`${n.host}:${r.copyPort}`)}">复制地址</button>
            <button type="button" class="btn btn-ghost btn-xs" data-copy-val="${esc(r.copyPort)}">复制端口</button>
          </div>`
        : `<button type="button" class="btn btn-ghost btn-xs" data-copy-val="${esc(r.copyPort)}">复制范围</button>`;
      return `<tr><td class="mono" style="font-weight:600">${labelHtml}</td><td>${statusHtml}</td><td class="mono">${usedHtml}</td><td>${actHtml}</td></tr>`;
    }).join('') : `<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">${q || state.portFilter !== 'all' ? '没有匹配的端口记录' : '暂无端口记录'}</td></tr>`;

    $$('[data-copy-val]', tb).forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyVal)));
  }

  $$('#nd-port-filters [data-port-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.portFilter = btn.dataset.portFilter;
      renderNodePortsTab();
    });
  });
  $('#nd-port-search')?.addEventListener('input', (e) => {
    state.portQuery = e.target.value;
    renderNodePortsTab();
  });
  $('#nd-jump-ports')?.addEventListener('click', () => switchNodeTab('ports'));

  function switchNodeTab(target) {
    $$('[data-nd-tab]').forEach((t) => t.classList.toggle('active', t.dataset.ndTab === target));
    $$('#node-detail .tab-pane').forEach((p) => p.classList.toggle('hidden', p.id !== `nd-tab-${target}`));
    $('#nd-stat-ports-btn')?.classList.toggle('is-active', target === 'ports');
    if (target === 'ports') renderNodePortsTab();
    if (target === 'config' && state.selectedNodeId) loadNodeConfig();
    if (target === 'hub-admin' && state.selectedNodeId) loadHubAdminTab();
    if (target === 'hub-account' && state.selectedNodeId) renderHubAccountTab();
  }

  function applyNodeDetailVisibility(n) {
    const isHub = !!n.hubEnabled;
    const isLoggedIn = isHub && !!n.hubLoggedIn;
    const isAdmin = !isHub || (isLoggedIn && n.hubRole === 'admin');

    $('#nd-hub-sync').classList.toggle('hidden', !isLoggedIn);
    $('#nd-hub-login-btn').classList.toggle('hidden', !isHub);
    $('#nd-hub-register-btn').classList.toggle('hidden', !isHub);
    $('#nd-creds').classList.toggle('hidden', isHub);
    $('#nd-edit').classList.toggle('hidden', isHub);
    $('#nd-ssh-uninstall').classList.toggle('hidden', !!n.local);

    $('#nd-tab-btn-ops').classList.toggle('hidden', !isAdmin);
    $('#nd-tab-btn-config').classList.toggle('hidden', !isAdmin);
    $('#nd-tab-btn-hub-admin').classList.toggle('hidden', !(isLoggedIn && n.hubRole === 'admin'));
    $('#nd-tab-btn-hub-account').classList.toggle('hidden', !isLoggedIn);
    $('#nd-clear-offline').classList.toggle('hidden', !isAdmin);
  }

  async function openNodeDetail(id) {
    const isSwitch = state.selectedNodeId !== id;
    state.selectedNodeId = id;
    if (isSwitch) {
      state.configLoadedNodeId = null;
      state.portFilter = 'all';
      state.portQuery = '';
      if ($('#nd-port-search')) $('#nd-port-search').value = '';
      $('#nd-cfg-editor').value = '';
      $('#nd-save-cfg').disabled = true;
      $('#nd-ops-output').textContent = '点击上方按钮查看 frps 状态或日志...';
      switchNodeTab('proxies');
    }
    renderNodes();
    const panel = $('#node-detail');
    panel.classList.remove('hidden');
    $('#nd-status-badge').className = 'badge badge-subtle';
    $('#nd-status-badge').textContent = '连接中...';
    $('#nd-alert').classList.add('hidden');

    try {
      const ov = await api(`/api/v1/nodes/${encodeURIComponent(id)}/overview`);
      if (state.selectedNodeId !== id) return;
      const n = ov.node;
      applyNodeDetailVisibility(n);
      $('#nd-title').textContent = n.name;
      if (n.hubEnabled) {
        const who = n.hubLoggedIn ? `${n.hubUsername} (${n.hubRole === 'admin' ? '管理员' : '普通用户'})` : '尚未登录';
        $('#nd-subtitle').textContent = `${n.host}:${n.bindPort}  ·  Hub ${n.hubUrl || ''}  ·  账号: ${who}  ·  ID: ${n.id}`;
      } else {
        $('#nd-subtitle').textContent = `${n.host}:${n.bindPort}  ·  Dashboard ${n.dashboardUrl}  ·  ID: ${n.id}`;
      }
      $('#nd-ops-via').textContent = sshVia(n);

      const badge = $('#nd-status-badge');
      if (ov.online) {
        badge.className = 'badge badge-ok';
        const roleTag = n.hubEnabled ? (n.hubRole === 'admin' ? ' · 管理员' : ' · 普通用户') : '';
        badge.textContent = `在线 · v${ov.serverInfo?.version || n.frpVersion || ''}${roleTag}`;
      } else if (n.hubEnabled && !n.hubLoggedIn) {
        badge.className = 'badge badge-warn';
        badge.textContent = '待注册 / 未登录';
        $('#nd-alert').innerHTML = `
          <div>此远程服务端尚未登录账号：可通过 <strong>SSH 注册管理员或普通账号</strong>，或直接输入已有账号密码登录。</div>
          <div class="actions" style="margin-top:10px">
            <button type="button" class="btn btn-primary btn-sm" id="nd-inline-reg">SSH 注册账号</button>
            <button type="button" class="btn btn-secondary btn-sm" id="nd-inline-login">账号密码登录</button>
          </div>`;
        $('#nd-alert').classList.remove('hidden');
        $('#nd-inline-reg').onclick = () => openHubRegisterModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', name: n.name, role: 'admin' });
        $('#nd-inline-login').onclick = () => openHubLoginModal({ nodeId: n.id, host: n.host, hubPort: n.hubPort || 7500, name: n.name, certFingerprint: n.hubCertFingerprint || '' });
      } else {
        badge.className = 'badge badge-err';
        badge.textContent = n.hubEnabled ? 'Hub / frps 不可达' : 'Dashboard 离线 / 不可达';
        $('#nd-alert').textContent = ov.error || `无法访问服务端接口，请检查安全组端口，或${n.local ? '在本机' : '通过 SSH'}查看日志。`;
        $('#nd-alert').classList.remove('hidden');
      }

      const info = ov.serverInfo || {};
      // A list, never null: the empty state of a node nothing is registered with.
      const proxies = ov.proxies || [];
      const clients = ov.clients || [];
      state.selectedOverview = ov;

      const usedPortsMap = ov.usedPorts || {};
      const usedPorts = Object.keys(usedPortsMap).sort((a, b) => Number(a) - Number(b));
      const allowPortsRaw = info.allowPortsStr || n.allowPorts || '';
      const parsedPorts = parseAllowPorts(allowPortsRaw);
      const portRows = buildPortRows(parsedPorts, usedPortsMap);
      const usedInAllowed = parsedPorts.unrestricted
        ? usedPorts.length
        : portRows.reduce((acc, r) => acc + (r.extra ? 0 : (r.kind === 'range' ? r.usedEntries.length : (r.status === 'used' ? 1 : 0))), 0);
      const freePortCount = parsedPorts.unrestricted ? null : Math.max(0, parsedPorts.totalPorts - usedInAllowed);

      const portsTabBtn = $('#nd-tab-btn-ports');
      if (portsTabBtn) {
        portsTabBtn.textContent = parsedPorts.unrestricted ? `端口列表 (${usedPorts.length})` : `允许端口 (${parsedPorts.totalPorts})`;
      }

      const activePortTab = $('[data-nd-tab="ports"]')?.classList.contains('active');
      $('#nd-stats').innerHTML = [
        ['客户端连接', info.clientCounts ?? '-'],
        ['活跃连接', info.curConns ?? '-'],
        ['在线隧道', proxies.length],
        ['入站流量', ov.online ? formatBytes(info.totalTrafficIn) : '-'],
        ['出站流量', ov.online ? formatBytes(info.totalTrafficOut) : '-'],
      ].map(([k, v]) => `<div class="stat-box"><div class="stat-label">${k}</div><div class="stat-val">${esc(v)}</div></div>`).join('')
        + `<button type="button" id="nd-stat-ports-btn" class="stat-box stat-btn ${activePortTab ? 'is-active' : ''}" title="${esc(allowPortsRaw || '不限制')}">
            <div class="stat-head"><span class="stat-label">允许端口</span><span class="stat-link">列表 ›</span></div>
            <div class="stat-val">${parsedPorts.unrestricted ? '不限制' : `${parsedPorts.totalPorts.toLocaleString()} 个`}</div>
            <div class="stat-sub">${parsedPorts.unrestricted ? `已占用 ${usedPorts.length} 个` : `已用 ${usedInAllowed} · 空闲 ${freePortCount.toLocaleString()}`}</div>
          </button>`;
      $('#nd-stat-ports-btn')?.addEventListener('click', () => switchNodeTab('ports'));

      $('#nd-ports-summary').textContent = usedPorts.length
        ? `已占用 ${usedPorts.length} 个远程端口${usedPorts.length <= 6 ? `（${usedPorts.join(', ')}）` : ''}`
        : '暂无已占用的远程端口';
      renderNodePortsTab();

      const ptb = $('#nd-proxies-tbody');
      ptb.innerHTML = proxies.length ? proxies.map((p) => {
        const remote = p.conf?.remotePort
          ? `:${p.conf.remotePort}`
          : (p.conf?.customDomains?.join(', ') || p.conf?.subdomain || '-');
        return `<tr>
          <td class="mono">${esc(p.name)}</td>
          <td><span class="badge badge-info">${esc(p.type)}</span></td>
          <td><span class="badge ${p.status === 'online' ? 'badge-ok' : 'badge-subtle'}">${esc(p.status)}</span></td>
          <td class="mono">${esc(remote)}</td>
          <td class="mono">${p.curConns}</td>
          <td class="mono">${formatBytes(p.todayTrafficIn)} / ${formatBytes(p.todayTrafficOut)}</td>
          <td class="mono muted">${esc(p.lastStartTime || '-')}</td>
        </tr>`;
      }).join('') : `<tr><td colspan="7" class="muted">当前暂无隧道</td></tr>`;

      const ctb = $('#nd-clients-tbody');
      ctb.innerHTML = clients.length ? clients.map((c) => `<tr>
        <td class="mono">${esc(c.clientID || c.key)}</td>
        <td>${esc(c.hostname || '-')}</td>
        <td class="mono">${esc(c.clientIP || '-')}</td>
        <td class="mono">${esc(c.version || '-')}</td>
        <td><span class="badge ${c.online ? 'badge-ok' : 'badge-subtle'}">${c.online ? 'online' : 'offline'}</span></td>
      </tr>`).join('') : `<tr><td colspan="5" class="muted">暂无已连接客户端</td></tr>`;
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  $$('[data-nd-tab]').forEach((tab) => {
    tab.addEventListener('click', () => switchNodeTab(tab.dataset.ndTab));
  });

  $('#nd-close').addEventListener('click', () => {
    state.selectedNodeId = null;
    state.configLoadedNodeId = null;
    $('#nd-cfg-editor').value = '';
    $('#nd-save-cfg').disabled = true;
    $('#node-detail').classList.add('hidden');
    renderNodes();
  });
  $('#nd-refresh').addEventListener('click', () => state.selectedNodeId && openNodeDetail(state.selectedNodeId));
  $('#nd-edit').addEventListener('click', () => {
    const n = state.nodes.find((x) => x.id === state.selectedNodeId);
    if (!n) return;
    const f = $('#edit-node-form');
    f.reset();
    f.elements.nodeId.value = n.id;
    f.elements.name.value = n.name || '';
    f.elements.host.value = n.host || '';
    f.elements.bindPort.value = n.bindPort || 7000;
    f.elements.dashboardPort.value = n.dashboardPort || 7500;
    f.elements.dashboardUser.value = n.dashboardUser || '';
    f.elements.sshUser.value = n.sshUser || '';
    f.elements.sshPort.value = n.sshPort || 22;
    f.elements.serviceName.value = n.serviceName || 'frps';
    f.elements.installDir.value = n.installDir || '/opt/frpdeck-frps';
    f.elements.dashboardTls.checked = !!n.dashboardTls;
    f.elements.tlsOnly.checked = !!n.tlsOnly;
    f.elements.local.checked = !!n.local;
    // The stored key is not sent back to the browser; what it is, is.
    const ki = n.sshKeyInfo || {};
    const cur = f.querySelector('.key-current');
    cur.textContent = ki.format
      ? `已保存私钥：${ki.label || '私钥'} · ${ki.formatLabel || ''} · ${ki.encrypted ? '已加密' : '未加密'}${ki.fingerprint ? ' · ' + ki.fingerprint : ''}`
      : '该节点还没有保存 SSH 私钥。';
    cur.classList.remove('hidden');
    openModal('#modal-edit-node');
  });

  $('#edit-node-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const id = fd.get('nodeId');
    const body = {
      name: fd.get('name').trim(),
      host: fd.get('host').trim(),
      bindPort: Number(fd.get('bindPort')) || 0,
      dashboardPort: Number(fd.get('dashboardPort')) || 0,
      dashboardUser: fd.get('dashboardUser').trim(),
      dashboardPassword: fd.get('dashboardPassword'),
      token: fd.get('token').trim(),
      sshUser: fd.get('sshUser').trim(),
      sshPort: Number(fd.get('sshPort')) || 0,
      sshPassword: fd.get('sshPassword'),
      sudoPassword: fd.get('sudoPassword'),
      sshKey: fd.get('sshKey').trim(),
      sshKeyPass: fd.get('sshKeyPass'),
      serviceName: fd.get('serviceName').trim(),
      installDir: fd.get('installDir').trim(),
      dashboardTls: fd.get('dashboardTls') === 'on',
      tlsOnly: fd.get('tlsOnly') === 'on',
      local: fd.get('local') === 'on',
    };
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(id)}`, { method: 'PUT', body });
      closeModals();
      toast('节点信息已更新', 'ok');
      await loadNodes();
      if (state.selectedNodeId === id) openNodeDetail(id);
    } catch (err) { toast(err.message, 'err'); }
  });
  $('#nd-clear-offline').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/proxies/offline`, { method: 'DELETE' });
      toast('已清理离线隧道', 'ok');
      openNodeDetail(state.selectedNodeId);
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#nd-probe').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    try {
      const res = await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/probe`);
      const text = [
        `目标主机: ${res.host}`,
        `BindPort (${res.bindPort.port}): ${res.bindPort.reachable ? '可达 (' + res.bindPort.latencyMs + 'ms)' : '不可达 - ' + res.bindPort.message}`,
        `Dashboard (${res.dashboardPort.port}): ${res.dashboardPort.reachable ? '可达 (' + res.dashboardPort.latencyMs + 'ms)' : '不可达 - ' + res.dashboardPort.message}`,
      ].join('\n');
      showViewer('网络连通性诊断', text);
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#nd-creds').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    try {
      const c = await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/credentials`);
      const text = [
        `Host: ${c.host}`,
        `BindPort: ${c.bindPort}`,
        `Token: ${c.token}`,
        `Dashboard URL: ${c.dashboardUrl}`,
        `Dashboard User: ${c.dashboardUser}`,
        `Dashboard Password: ${c.dashboardPassword}`,
      ].join('\n');
      showViewer('服务端连接与登录凭证', text);
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#nd-create-client').addEventListener('click', () => {
    openCreateClientModal(state.selectedNodeId);
  });

  $$('[data-svc-act]').forEach((b) => {
    b.addEventListener('click', async () => {
      if (!state.selectedNodeId) return;
      const act = b.dataset.svcAct;
      const n = selectedNode();
      if (act === 'uninstall') {
        if (n.hubEnabled || !n.local) {
          // Forced SSH uninstall modal requiring explicit SSH credentials!
          openSSHUninstallModal({
            nodeId: n.id,
            host: n.host,
            sshPort: n.sshPort || 22,
            sshUser: n.sshUser || 'root',
            serviceName: n.serviceName || '',
          });
          return;
        }
        if (!confirm('确定停止并彻底卸载本机上的 frps 吗？')) return;
      }
      const via = n.hubEnabled ? '通过远程 Hub API' : (n.local ? '在本机' : '通过 SSH');
      $('#nd-ops-output').textContent = `正在${via}执行 ${act} ...`;
      try {
        const res = await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/service/${act}`, { method: 'POST' });
        $('#nd-ops-output').textContent = res.output || '(无输出)';
        toast(`执行 ${act} 成功`, 'ok');
        if (act !== 'status') openNodeDetail(state.selectedNodeId);
      } catch (err) {
        $('#nd-ops-output').textContent = '错误: ' + err.message;
        toast(err.message, 'err');
      }
    });
  });

  // ---------- Hub Account & Admin Tabs ----------
  async function loadHubAdminTab() {
    const id = state.selectedNodeId;
    if (!id) return;
    const tbody = $('#nd-hub-users-tbody');
    tbody.innerHTML = '<tr><td colspan="5" class="muted">加载中...</td></tr>';
    try {
      const users = await api(`/api/v1/nodes/${encodeURIComponent(id)}/hub/users`);
      if (state.selectedNodeId !== id) return;
      renderHubUsersTable(users || []);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">${esc(err.message)}</td></tr>`;
    }
  }

  function renderHubUsersTable(users) {
    const tbody = $('#nd-hub-users-tbody');
    const meName = selectedNode().hubUsername || '';
    tbody.innerHTML = users.length ? users.map((u) => {
      const isMe = u.username === meName;
      const roleBadge = u.role === 'admin'
        ? '<span class="badge badge-ok">管理员</span>'
        : '<span class="badge badge-info">普通用户</span>';
      const stBadge = u.disabled
        ? '<span class="badge badge-err">已停用</span>'
        : '<span class="badge badge-ok">正常</span>';
      const created = u.createdAt ? new Date(u.createdAt).toLocaleString() : '-';
      return `<tr>
        <td class="mono">${esc(u.username)}${isMe ? ' <span class="badge badge-subtle">当前</span>' : ''}</td>
        <td>${roleBadge}</td>
        <td>${stBadge}</td>
        <td class="mono muted">${esc(created)}</td>
        <td>
          <div class="actions">
            ${u.role === 'admin'
              ? `<button class="btn btn-ghost btn-xs" data-hu-role="user" data-hu-id="${esc(u.id)}">设为普通用户</button>`
              : `<button class="btn btn-secondary btn-xs" data-hu-role="admin" data-hu-id="${esc(u.id)}">设为管理员</button>`}
            ${u.disabled
              ? `<button class="btn btn-secondary btn-xs" data-hu-dis="0" data-hu-id="${esc(u.id)}">启用</button>`
              : `<button class="btn btn-ghost btn-xs" data-hu-dis="1" data-hu-id="${esc(u.id)}">停用</button>`}
            ${!isMe ? `<button class="btn btn-danger btn-xs" data-hu-del="${esc(u.id)}" data-hu-name="${esc(u.username)}">删除</button>` : ''}
          </div>
        </td>
      </tr>`;
    }).join('') : '<tr><td colspan="5" class="muted">暂无已注册账号</td></tr>';

    $$('[data-hu-role]', tbody).forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/users/${encodeURIComponent(b.dataset.huId)}`, {
          method: 'PUT', body: { role: b.dataset.huRole },
        });
        toast('账号角色已更新', 'ok');
        loadHubAdminTab();
      } catch (err) { toast(err.message, 'err'); }
    }));
    $$('[data-hu-dis]', tbody).forEach((b) => b.addEventListener('click', async () => {
      const disabled = b.dataset.huDis === '1';
      try {
        await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/users/${encodeURIComponent(b.dataset.huId)}`, {
          method: 'PUT', body: { disabled },
        });
        toast(disabled ? '已停用该账号并阻断其连接' : '已重新启用该账号', 'ok');
        loadHubAdminTab();
      } catch (err) { toast(err.message, 'err'); }
    }));
    $$('[data-hu-del]', tbody).forEach((b) => b.addEventListener('click', async () => {
      if (!confirm(`确定删除账号「${b.dataset.huName}」？该账号将立即失效。`)) return;
      try {
        await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/users/${encodeURIComponent(b.dataset.huDel)}`, { method: 'DELETE' });
        toast('账号已删除', 'ok');
        loadHubAdminTab();
      } catch (err) { toast(err.message, 'err'); }
    }));
  }

  $('#nd-hub-users-refresh').addEventListener('click', loadHubAdminTab);
  $('#nd-hub-add-user-ssh').addEventListener('click', () => {
    const n = selectedNode();
    openHubRegisterModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', name: n.name, role: 'user' });
  });

  function renderHubAccountTab() {
    const n = selectedNode();
    $('#nd-hub-account-info').innerHTML = `
      <div class="kv-item"><span class="kv-label">当前账号</span><span class="kv-value">${esc(n.hubUsername || '-')}</span></div>
      <div class="kv-item"><span class="kv-label">角色权限</span><span class="kv-value">${n.hubRole === 'admin' ? '管理员 (admin)' : '普通用户 (user)'}</span></div>
      <div class="kv-item"><span class="kv-label">Hub 地址</span><span class="kv-value">${esc(n.hubUrl || '-')}</span></div>
      <div class="kv-item"><span class="kv-label">FRPC 隧道前缀</span><span class="kv-value">${esc(n.frpcUser ? n.frpcUser + '.*' : '-')}</span></div>
      <div class="kv-item"><span class="kv-label">TLS 指纹</span><span class="kv-value" style="font-size:11px;word-break:break-all">${esc(n.hubCertFingerprint || '-')}</span></div>
    `;
  }

  $('#nd-hub-sync').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/sync`, { method: 'POST' });
      toast('已从远程 Hub 同步最新凭据与端口配置', 'ok');
      await loadNodes();
      openNodeDetail(state.selectedNodeId);
    } catch (err) { toast(err.message, 'err'); }
  });
  $('#nd-hub-login-btn').addEventListener('click', () => {
    const n = selectedNode();
    openHubLoginModal({ nodeId: n.id, host: n.host, hubPort: n.hubPort || 7500, name: n.name, certFingerprint: n.hubCertFingerprint || '' });
  });
  $('#nd-hub-register-btn').addEventListener('click', () => {
    const n = selectedNode();
    openHubRegisterModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', name: n.name, role: n.hubLoggedIn ? 'user' : 'admin' });
  });
  $('#nd-ssh-uninstall').addEventListener('click', () => {
    const n = selectedNode();
    openSSHUninstallModal({ nodeId: n.id, host: n.host, sshPort: n.sshPort || 22, sshUser: n.sshUser || 'root', serviceName: n.serviceName || '' });
  });
  $('#nd-hub-rotate-frpc').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    if (!confirm('重置个人 FRPC Token 后，本机客户端将自动热更新，其他使用旧 Token 的设备需重新同步。继续？')) return;
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/frpc-token/rotate`, { method: 'POST' });
      toast('个人 FRPC Token 已重置并同步到本机客户端', 'ok');
      await Promise.all([loadNodes(), loadClients()]);
    } catch (err) { toast(err.message, 'err'); }
  });
  $('#nd-hub-logout').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    if (!confirm('确定退出此远程服务端账号吗？')) return;
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/logout`, { method: 'POST' });
      toast('已退出当前远程服务端账号', 'ok');
      await loadNodes();
      openNodeDetail(state.selectedNodeId);
    } catch (err) { toast(err.message, 'err'); }
  });
  $('#nd-hub-pass-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.selectedNodeId) return;
    const fd = new FormData(e.target);
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/hub/password`, {
        method: 'POST',
        body: { oldPassword: fd.get('oldPassword'), newPassword: fd.get('newPassword') },
      });
      e.target.reset();
      toast('远程服务端账号密码已更新（其他电脑的旧登录态已吊销）', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#nd-fetch-logs').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    $('#nd-ops-output').textContent = '正在拉取 frps 日志...';
    try {
      const res = await api(`/api/v1/nodes/${encodeURIComponent(state.selectedNodeId)}/logs?lines=120`);
      $('#nd-ops-output').textContent = res.logs || '(日志为空)';
    } catch (err) {
      $('#nd-ops-output').textContent = '错误: ' + err.message;
      toast(err.message, 'err');
    }
  });

  async function loadNodeConfig() {
    const targetId = state.selectedNodeId;
    if (!targetId) return;
    state.configLoadedNodeId = null;
    $('#nd-save-cfg').disabled = true;
    $('#nd-cfg-editor').value = '读取中...';
    try {
      const res = await api(`/api/v1/nodes/${encodeURIComponent(targetId)}/config`);
      if (state.selectedNodeId !== targetId) return;
      $('#nd-cfg-editor').value = res.content || '';
      state.configLoadedNodeId = targetId;
      $('#nd-save-cfg').disabled = false;
    } catch (err) {
      if (state.selectedNodeId === targetId) {
        $('#nd-cfg-editor').value = '';
        $('#nd-save-cfg').disabled = true;
      }
      toast(err.message, 'err');
    }
  }
  $('#nd-load-cfg').addEventListener('click', loadNodeConfig);
  $('#nd-save-cfg').addEventListener('click', async () => {
    const targetId = state.selectedNodeId;
    if (!targetId || state.configLoadedNodeId !== targetId) {
      toast('请先点击「重新读取」加载当前节点的配置后再保存', 'err');
      return;
    }
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(targetId)}/config`, {
        method: 'PUT',
        body: { content: $('#nd-cfg-editor').value, restart: true },
      });
      toast('frps.toml 校验通过并已重启生效', 'ok');
      await loadNodes();
      if (state.selectedNodeId === targetId) openNodeDetail(targetId);
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- Hub SSH Register / Login / Forced SSH Uninstall Modals ----------
  function openHubRegisterModal(prefill = {}) {
    const f = $('#hub-register-form');
    f.reset();
    f.elements.nodeId.value = prefill.nodeId || '';
    f.elements.host.value = prefill.host || '';
    f.elements.sshPort.value = prefill.sshPort || 22;
    f.elements.sshUser.value = prefill.sshUser || 'root';
    f.elements.name.value = prefill.name || '';
    f.elements.role.value = prefill.role || 'admin';
    $('#btn-hub-reg-submit').disabled = false;
    openModal('#modal-hub-register');
  }

  function openHubLoginModal(prefill = {}) {
    const f = $('#hub-login-form');
    f.reset();
    f.elements.nodeId.value = prefill.nodeId || '';
    f.elements.host.value = prefill.host || '';
    f.elements.hubPort.value = prefill.hubPort || 7500;
    f.elements.name.value = prefill.name || '';
    f.elements.certFingerprint.value = prefill.certFingerprint || '';
    openModal('#modal-hub-login');
  }

  function openSSHUninstallModal(prefill = {}) {
    const f = $('#ssh-uninstall-form');
    f.reset();
    f.elements.nodeId.value = prefill.nodeId || '';
    f.elements.host.value = prefill.host || '';
    f.elements.sshPort.value = prefill.sshPort || 22;
    f.elements.sshUser.value = prefill.sshUser || 'root';
    f.elements.serviceName.value = prefill.serviceName || '';
    f.elements.autoBackup.checked = true;
    $('#ssh-uninstall-backup-name-wrap').classList.remove('hidden');
    $('#ssh-uninstall-log-wrap').classList.add('hidden');
    $('#ssh-uninstall-backup-result').classList.add('hidden');
    $('#ssh-uninstall-backup-result').innerHTML = '';
    $('#ssh-uninstall-log').textContent = '';
    $('#btn-ssh-uninstall-submit').disabled = false;
    openModal('#modal-ssh-uninstall');
  }

  $('#ssh-uninstall-auto-backup')?.addEventListener('change', (e) => {
    $('#ssh-uninstall-backup-name-wrap').classList.toggle('hidden', !e.target.checked);
  });

  $('#btn-open-hub-register')?.addEventListener('click', () => openHubRegisterModal());
  $('#btn-open-hub-register-empty')?.addEventListener('click', () => openHubRegisterModal());
  $('#btn-open-hub-login')?.addEventListener('click', () => openHubLoginModal());
  $('#btn-open-hub-login-empty')?.addEventListener('click', () => openHubLoginModal());
  $('#btn-open-ssh-uninstall')?.addEventListener('click', () => openSSHUninstallModal());
  $('#btn-switch-legacy-login')?.addEventListener('click', () => { closeModals(); openLoginModal(); });

  $('#hub-register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const pass = fd.get('password');
    if (pass !== fd.get('passwordConfirm')) {
      toast('两次输入的密码不一致', 'err');
      return;
    }
    const btn = $('#btn-hub-reg-submit');
    btn.disabled = true;
    try {
      const res = await api('/api/v1/hub/register', {
        method: 'POST',
        body: {
          nodeId: fd.get('nodeId').trim(),
          host: fd.get('host').trim(),
          sshPort: Number(fd.get('sshPort')) || 22,
          sshUser: fd.get('sshUser').trim() || 'root',
          sshPassword: fd.get('sshPassword'),
          sudoPassword: fd.get('sudoPassword'),
          sshKey: fd.get('sshKey').trim(),
          sshKeyPass: fd.get('sshKeyPass'),
          sshInsecure: fd.get('sshInsecure') === 'on',
          name: fd.get('name').trim(),
          role: fd.get('role') || 'user',
          username: fd.get('username').trim(),
          password: pass,
        },
      });
      closeModals();
      const roleLabel = res.user.role === 'admin' ? '管理员' : '普通用户';
      if (res.loggedIn) {
        toast(`已通过 SSH 注册并登录 ${res.user.username}（${roleLabel}）`, 'ok');
      } else {
        toast(res.loginWarning || `账号 ${res.user.username}（${roleLabel}）已通过 SSH 注册成功`, 'info');
      }
      await loadNodes();
      switchView('nodes');
      if (res.node && res.node.id) openNodeDetail(res.node.id);
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  });

  $('#hub-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/v1/hub/login', {
        method: 'POST',
        body: {
          nodeId: fd.get('nodeId').trim(),
          host: fd.get('host').trim(),
          hubPort: Number(fd.get('hubPort')) || 7500,
          name: fd.get('name').trim(),
          username: fd.get('username').trim(),
          password: fd.get('password'),
          certFingerprint: fd.get('certFingerprint').trim(),
        },
      });
      closeModals();
      const roleLabel = res.user.role === 'admin' ? '管理员' : '普通用户';
      toast(`已登录 ${res.node.name}（${res.user.username} · ${roleLabel}）`, 'ok');
      await loadNodes();
      switchView('nodes');
      openNodeDetail(res.node.id);
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#ssh-uninstall-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const host = fd.get('host').trim();
    const autoBackup = fd.get('autoBackup') === 'on';
    const warnMsg = autoBackup
      ? `确认通过 SSH 卸载回收远程服务器 ${host} 上的 frps 与 frpdeck-hub 吗？卸载前将自动加密备份原配置与账号到本机，随后彻底清理远端文件。`
      : `确认不备份直接通过 SSH 彻底删除远程服务器 ${host} 上的 frps 与 frpdeck-hub 吗？远端配置与账号将不可恢复！`;
    if (!confirm(warnMsg)) return;

    const body = {
      nodeId: fd.get('nodeId').trim(),
      host,
      sshPort: Number(fd.get('sshPort')) || 22,
      sshUser: fd.get('sshUser').trim() || 'root',
      sshPassword: fd.get('sshPassword'),
      sudoPassword: fd.get('sudoPassword'),
      sshKey: fd.get('sshKey').trim(),
      sshKeyPass: fd.get('sshKeyPass'),
      sshInsecure: fd.get('sshInsecure') === 'on',
      serviceName: fd.get('serviceName').trim(),
      skipBackup: !autoBackup,
      backupName: (fd.get('backupName') || '').trim(),
      async: true,
    };

    const wrap = $('#ssh-uninstall-log-wrap');
    const logEl = $('#ssh-uninstall-log');
    const badge = $('#ssh-uninstall-badge');
    const bakBox = $('#ssh-uninstall-backup-result');
    const btn = $('#btn-ssh-uninstall-submit');
    wrap.classList.remove('hidden');
    bakBox.classList.add('hidden');
    bakBox.innerHTML = '';
    logEl.textContent = '';
    badge.className = 'badge badge-info';
    badge.textContent = '卸载中...';
    btn.disabled = true;

    try {
      const { jobId } = await api('/api/v1/deploy/uninstall', { method: 'POST', body });
      let finished = false;
      const done = (d) => {
        if (finished) return;
        finished = true;
        btn.disabled = false;
        if (d.status === 'success') {
          badge.className = 'badge badge-ok';
          badge.textContent = '卸载回收完成';
          toast(`远程服务器 ${host} 已卸载回收`, 'ok');
          if (body.nodeId && state.selectedNodeId === body.nodeId) {
            state.selectedNodeId = null;
            $('#node-detail').classList.add('hidden');
          }
          loadNodes();
          loadBackups();
          const res = d.result || {};
          if (res.backupId) {
            bakBox.innerHTML = `
              <div><strong>已加密备份到本机：</strong>${esc(res.backupName || res.backupId)} <span class="mono">(${esc(res.backupId)})</span>${res.backupUserCount ? ` · 含 ${res.backupUserCount} 个账号` : ''}</div>
              <div class="actions" style="margin-top:10px">
                <button type="button" class="btn btn-primary btn-sm" id="btn-redeploy-from-backup">恢复部署到原机 / 新服务器</button>
                <a class="btn btn-secondary btn-sm" href="/api/v1/backups/${encodeURIComponent(res.backupId)}/export" download>下载备份文件 (.json)</a>
              </div>
            `;
            bakBox.classList.remove('hidden');
            $('#btn-redeploy-from-backup').onclick = async () => {
              closeModals();
              await loadBackups();
              switchView('deploy');
              const df = $('#deploy-form');
              df.elements.target.value = 'ssh';
              df.elements.deployMode.value = 'restore';
              df.elements.host.value = host;
              df.elements.sshPort.value = body.sshPort || 22;
              df.elements.sshUser.value = body.sshUser || 'root';
              applyDeployTarget();
              $('#deploy-backup-select').value = res.backupId;
              applySelectedBackup();
            };
          }
        } else {
          badge.className = 'badge badge-err';
          badge.textContent = '卸载失败';
          logEl.textContent += '\n[ERROR] ' + (d.error || '未知错误') + '\n';
          logEl.scrollTop = logEl.scrollHeight;
          toast('卸载失败: ' + (d.error || ''), 'err');
        }
      };

      const poll = async () => {
        while (!finished) {
          await new Promise((r) => setTimeout(r, 1000));
          if (finished) return;
          try {
            const job = await api(`/api/v1/deploy/jobs/${encodeURIComponent(jobId)}`);
            if (Array.isArray(job.logs) && job.logs.length) {
              logEl.textContent = job.logs.join('\n') + '\n';
              logEl.scrollTop = logEl.scrollHeight;
            }
            if (job.status !== 'running') { done(job); return; }
          } catch (pe) { done({ status: 'failed', error: pe.message }); return; }
        }
      };

      const es = new EventSource(`/api/v1/deploy/jobs/${encodeURIComponent(jobId)}/stream`);
      es.addEventListener('log', (ev) => {
        const d = JSON.parse(ev.data);
        logEl.textContent += d.line + '\n';
        logEl.scrollTop = logEl.scrollHeight;
      });
      es.addEventListener('done', (ev) => { es.close(); done(JSON.parse(ev.data)); });
      es.onerror = () => { es.close(); if (!finished) poll(); };
    } catch (err) {
      btn.disabled = false;
      badge.className = 'badge badge-err';
      badge.textContent = '提交失败';
      toast(err.message, 'err');
    }
  });

  // Login Existing Node Modal (Legacy Dashboard)
  // The frps to adopt is either on a remote host or on this machine; the host
  // is optional for this machine.
  const applyLoginTarget = () => {
    const local = $('#login-local').checked;
    $$('#login-node-form .ssh-only').forEach((el) => el.classList.toggle('hidden', local));
    $$('#login-node-form .local-only').forEach((el) => el.classList.toggle('hidden', !local));
    $('#login-host').required = !local;
    $('#login-host-label').textContent = local ? '本机地址（可选，默认 127.0.0.1）' : '服务端 IP / 域名 *';
    $('#login-host').placeholder = local ? '留空用 127.0.0.1' : '1.2.3.4';
  };
  $('#login-local').addEventListener('change', applyLoginTarget);
  const openLoginModal = () => { $('#login-node-form').reset(); applyLoginTarget(); openModal('#modal-login-node'); };
  $('#btn-open-login-node')?.addEventListener('click', openLoginModal);
  $('#btn-open-login-node-empty')?.addEventListener('click', openLoginModal);

  $('#login-node-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {
      name: fd.get('name').trim(),
      host: fd.get('host').trim(),
      dashboardPort: Number(fd.get('dashboardPort')) || 7500,
      bindPort: Number(fd.get('bindPort')) || 0,
      dashboardUser: fd.get('dashboardUser').trim(),
      dashboardPassword: fd.get('dashboardPassword'),
      token: fd.get('token').trim(),
      sshUser: fd.get('sshUser').trim(),
      sshPassword: fd.get('sshPassword'),
      sshPort: Number(fd.get('sshPort')) || 22,
      sshKey: fd.get('sshKey').trim(),
      sshKeyPass: fd.get('sshKeyPass'),
      dashboardTls: fd.get('dashboardTls') === 'on',
      local: fd.get('local') === 'on',
      sudoPassword: fd.get('sudoPassword'),
    };
    try {
      const res = await api('/api/v1/nodes/login', { method: 'POST', body });
      closeModals();
      toast('已登录并纳管服务端节点', 'ok');
      await loadNodes();
      openNodeDetail(res.node.id);
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- Local Server Backups & Deploy Server ----------
  async function loadBackups() {
    try {
      state.backups = await api('/api/v1/backups');
      renderDeployBackups();
      renderHeroSummary();
    } catch {
      state.backups = [];
      renderHeroSummary();
    }
  }

  function renderDeployBackups() {
    const sel = $('#deploy-backup-select');
    if (!sel) return;
    const countEl = $('#deploy-backup-count');
    if (countEl) countEl.textContent = state.backups.length;
    const prev = sel.value;
    sel.innerHTML = `<option value="">（请选择备份，或点击右侧导入备份文件）</option>` +
      state.backups.map((b) => {
        const dt = b.createdAt ? new Date(b.createdAt).toLocaleString() : '';
        const src = b.sourceHost ? `原 ${b.sourceHost}:${b.bindPort}` : `端口 ${b.bindPort}`;
        const extra = b.hubEnabled ? `Hub:${b.hubPort || 7500}, ${b.userCount || 0}个账号` : `frps.toml${b.allowPorts ? ' · 端口段 ' + b.allowPorts : ''}`;
        return `<option value="${esc(b.id)}">${esc(b.name)} — ${esc(src)} (${esc(extra)}, ${dt})</option>`;
      }).join('');
    if (prev && state.backups.some((b) => b.id === prev)) {
      sel.value = prev;
    } else if (state.backups.length === 1) {
      sel.value = state.backups[0].id;
    }
    applySelectedBackup();
  }

  function applySelectedBackup() {
    const panel = $('#deploy-backup-panel');
    const sel = $('#deploy-backup-select');
    const actionsRow = $('#deploy-backup-actions');
    const exportLink = $('#btn-export-backup');
    const infoBox = $('#deploy-backup-info');
    const emptyHint = $('#deploy-backup-empty-hint');
    const freshWrap = $('#deploy-fresh-params');
    const tlsWrap = $('#deploy-tls-only-wrap');
    const initWrap = $('#deploy-init-account-section');
    if (!sel) return;

    const df = $('#deploy-form');
    const local = df.elements.target.value === 'local';
    const restoreMode = !local && df.elements.deployMode.value === 'restore';

    $$('#deploy-mode-switch .target-option').forEach((o) =>
      o.classList.toggle('selected', o.querySelector('input').checked));
    if (panel) panel.classList.toggle('hidden', !restoreMode);

    const bakId = restoreMode ? sel.value : '';
    const bak = state.backups.find((b) => b.id === bakId);
    const hasBak = !!bak;

    if (emptyHint) emptyHint.classList.toggle('hidden', !restoreMode || state.backups.length > 0);
    if (actionsRow) actionsRow.classList.toggle('hidden', !hasBak);
    if (exportLink && hasBak) exportLink.href = `/api/v1/backups/${encodeURIComponent(bak.id)}/export`;
    infoBox.classList.toggle('hidden', !hasBak);
    freshWrap.classList.toggle('hidden', restoreMode);
    tlsWrap.classList.toggle('hidden', restoreMode);
    if (!local) {
      // Full Hub backup restores original accounts; plain frps.toml backup allows creating initial admin account!
      initWrap.classList.toggle('hidden', restoreMode && hasBak && !!bak.hubEnabled);
    }

    if (!bak) return;

    const f = df.elements;
    if (bak.bindPort) f.bindPort.value = bak.bindPort;
    if (bak.hubPort) f.dashboardPort.value = bak.hubPort;
    if (!bak.hubEnabled && f.allowLegacyTokenClients) {
      f.allowLegacyTokenClients.checked = true;
    }
    const targetHost = (f.host.value || '').trim();
    const sameHost = targetHost && bak.sourceHost && targetHost.toLowerCase() === bak.sourceHost.toLowerCase();
    let modeHint;
    if (bak.hubEnabled) {
      modeHint = sameHost
        ? '同机恢复：将原样还原原 frps.toml、全部账号及原 TLS 证书指纹（其他电脑免重登自动恢复连接）。'
        : (targetHost
          ? `迁移到新服务器 (${targetHost})：将原样还原原 frps.toml 与全部账号，并为新服务器签发独立 TLS 证书。`
          : '填写上方目标服务器 IP 与 SSH 信息即可恢复：同机保留原 TLS 指纹，换新服务器则迁移全部配置与账号并签发新 TLS 证书。');
    } else {
      modeHint = '检测到这是一份纯 frps.toml 配置备份：部署到新服务器时将继承原绑定端口、Token 与 allowPorts 等配置，并自动启用 frpdeck-hub 控制面（可在下方顺便注册管理员账号）。';
    }

    infoBox.innerHTML = `
      <div><strong>将从此备份恢复：</strong>${esc(bak.name)} <span class="mono">(${esc(bak.id)})</span></div>
      <div class="muted" style="font-size:12px;margin-top:4px">
        ${bak.sourceHost ? `原主机 ${esc(bak.sourceHost)} · ` : ''}bindPort=${bak.bindPort}${bak.allowPorts ? ` · allowPorts=${esc(bak.allowPorts)}` : ''}${bak.hubEnabled ? ` · Hub 端口=${bak.hubPort} · 原账号数=${bak.userCount}` : ' · 纯 frps.toml'} · 目录 ${esc(bak.installDir)} (${esc(bak.serviceName)}.service)
      </div>
      <div style="font-size:12px;margin-top:6px">${esc(modeHint)}</div>
    `;
  }

  $$('#deploy-form input[name="deployMode"]').forEach((r) => r.addEventListener('change', applySelectedBackup));
  $('#deploy-backup-select')?.addEventListener('change', applySelectedBackup);
  $('#deploy-host')?.addEventListener('input', () => {
    if ($('#deploy-form').elements.deployMode.value === 'restore') applySelectedBackup();
  });
  $('#deploy-backup-file')?.addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    e.target.value = '';
    if (file.size > 4 * 1024 * 1024) {
      toast('备份文件过大（上限 4MB）', 'err');
      return;
    }
    try {
      const content = await file.text();
      const imported = await api('/api/v1/backups/import', {
        method: 'POST',
        body: { filename: file.name, content },
      });
      toast(`已导入备份：${imported.name}`, 'ok');
      await loadBackups();
      $('#deploy-form').elements.deployMode.value = 'restore';
      $('#deploy-backup-select').value = imported.id;
      applySelectedBackup();
    } catch (err) {
      toast('导入备份失败: ' + err.message, 'err');
    }
  });
  $('#btn-preview-backup')?.addEventListener('click', async () => {
    const id = $('#deploy-backup-select')?.value;
    if (!id) return;
    try {
      const d = await api(`/api/v1/backups/${encodeURIComponent(id)}`);
      const header = [
        `# 备份 ID: ${d.id}`,
        `# 名称: ${d.name}`,
        `# 来源主机: ${d.sourceHost}`,
        `# 端口: bindPort=${d.bindPort}, hubPort=${d.hubPort || '-'}, allowPorts=${d.allowPorts || '不限制'}`,
        `# Hub 数据: 启用=${d.hubEnabled}, 账号数=${d.userCount}, 含原TLS证书=${d.hasTlsCert}`,
        `# 安装路径: ${d.installDir} (${d.serviceName}.service)`,
        '',
      ].join('\n');
      showViewer(`备份配置预览 · ${d.name}`, header + (d.frpsToml || '(无 frps.toml)'));
    } catch (err) { toast(err.message, 'err'); }
  });
  $('#btn-delete-backup')?.addEventListener('click', async () => {
    const id = $('#deploy-backup-select')?.value;
    if (!id) return;
    const bak = state.backups.find((b) => b.id === id);
    if (!confirm(`确认永久删除本地备份「${bak?.name || id}」吗？删除后将无法再从此快照恢复。`)) return;
    try {
      await api(`/api/v1/backups/${encodeURIComponent(id)}`, { method: 'DELETE' });
      toast('本地备份已删除', 'ok');
      $('#deploy-backup-select').value = '';
      await loadBackups();
    } catch (err) { toast(err.message, 'err'); }
  });

  function readDeployForm() {
    const fd = new FormData($('#deploy-form'));
    const local = fd.get('target') === 'local';
    const restoreMode = !local && fd.get('deployMode') === 'restore';
    const backupId = restoreMode ? (fd.get('backupId') || '').trim() : '';
    const bak = backupId ? state.backups.find((b) => b.id === backupId) : null;
    const skipInitAcct = local || (restoreMode && bak && bak.hubEnabled);
    const mgmtPort = Number(fd.get('dashboardPort')) || 7500;
    return {
      name: fd.get('name').trim(),
      host: fd.get('host').trim(),
      sshPort: Number(fd.get('sshPort')) || 22,
      sshUser: fd.get('sshUser').trim() || 'root',
      sshPassword: fd.get('sshPassword'),
      sudoPassword: fd.get('sudoPassword'),
      sshKey: fd.get('sshKey').trim(),
      sshKeyPass: fd.get('sshKeyPass'),
      sshInsecure: fd.get('sshInsecure') === 'on',
      saveSsh: fd.get('saveSsh') === 'on',
      bindPort: backupId ? 0 : (Number(fd.get('bindPort')) || 7000),
      dashboardPort: backupId ? 0 : mgmtPort,
      hubPort: backupId ? 0 : mgmtPort,
      dashboardUser: backupId ? '' : (fd.get('dashboardUser').trim() || 'admin'),
      dashboardPassword: backupId ? '' : fd.get('dashboardPassword').trim(),
      token: backupId ? '' : fd.get('token').trim(),
      allowPorts: backupId ? '' : fd.get('allowPorts').trim(),
      vhostHttpPort: backupId ? 0 : (Number(fd.get('vhostHttpPort')) || 0),
      vhostHttpsPort: backupId ? 0 : (Number(fd.get('vhostHttpsPort')) || 0),
      subdomainHost: backupId ? '' : fd.get('subdomainHost').trim(),
      frpVersion: backupId ? '' : fd.get('frpVersion').trim(),
      openFirewall: fd.get('openFirewall') === 'on',
      tlsOnly: backupId ? false : (fd.get('tlsOnly') === 'on'),
      force: local && fd.get('force') === 'on',
      enableHub: !local,
      noRedeploy: !local,
      allowLegacyTokenClients: !local && fd.get('allowLegacyTokenClients') === 'on',
      backupId,
      restoreMode,
      initUsername: skipInitAcct ? '' : (fd.get('initUsername') || '').trim(),
      initPassword: skipInitAcct ? '' : (fd.get('initPassword') || ''),
      initRole: skipInitAcct ? '' : (fd.get('initRole') || 'admin'),
      local,
    };
  }

  // applyDeployTarget shows the fields of the chosen target and words the
  // buttons for it. The probe result belongs to the target it was taken on, so
  // switching clears it.
  function applyDeployTarget() {
    const local = readDeployForm().local;
    $$('#deploy-form .ssh-only').forEach((el) => el.classList.toggle('hidden', local));
    $$('#deploy-form .legacy-only').forEach((el) => el.classList.toggle('hidden', !local));
    $$('#deploy-target-switch .target-option').forEach((o) =>
      o.classList.toggle('selected', o.querySelector('input').checked));
    $('#deploy-form input[name="saveSsh"]').checked = local;
    $('#deploy-host').required = !local;
    $('#deploy-host').placeholder = local ? '留空用 127.0.0.1；也可填本机对外地址' : '例如：1.2.3.4';
    $('#deploy-host-label').textContent = local ? '本机对外地址（可选）' : '服务器 IP / 域名 *';
    $('#deploy-mgmt-port-label').textContent = local ? 'Dashboard 端口' : 'Hub 管理端口 (HTTPS)';
    $('#deploy-sudo-label').textContent = local ? 'Sudo 密码（frpdeck 以 root 运行或有免密 sudo 时留空）' : 'Sudo 密码（非 root 且非免密时）';
    $('#deploy-sudo').placeholder = local ? '留空则尝试免密 sudo' : '留空则默认同 SSH 密码';
    $('#deploy-save-label').textContent = local ? '加密保存 sudo 密码（用于后续运维）' : '可选：加密保存 SSH 凭证（Hub 运维无需 SSH，卸载时仍需重新输入）';
    $('#btn-test-ssh').textContent = local ? '探查本机' : '测试连接并探查是否已部署';
    $('#btn-deploy-submit').textContent = local ? '一键部署到本机' : '一键部署远程服务端';
    const emb = state.embedded;
    const embNote = (!local && emb && emb.frpVersion && (emb.frps || []).length)
      ? ` 已内置 frps v${emb.frpVersion} 与精简版 Hub（${emb.frps.join(' / ')}），部署无需临时下载。`
      : '';
    $('#deploy-target-hint').textContent = local
      ? '不经过 SSH，直接安装到 frpdeck 所在的这台 Linux 机器。需要 root 权限。'
      : '通过 SSH 部署 frps + frpdeck-hub 控制面：先探查是否已部署（不可重复部署），可同时注册初始管理员账号，或后续随时通过 SSH 注册管理员/普通账号。' + embNote;
    $('#deploy-scan-card').classList.add('hidden');
    applySelectedBackup();
  }
  $$('#deploy-form input[name="target"]').forEach((r) => r.addEventListener('change', applyDeployTarget));
  applyDeployTarget();

  // ---------- pre-deploy probe: what the target already runs ----------
  function showScan(scan, { allowForce = false } = {}) {
    const conflicts = scan.conflicts || [];
    const hard = conflicts.filter((c) => c.hard).length;
    const where = scan.local ? '本机' : '目标机';
    const card = $('#deploy-scan-card');
    const badge = $('#deploy-scan-badge');
    let badgeCls = 'badge badge-ok', badgeText = '未部署，可安装', head;
    const actions = [];

    if (scan.alreadyDeployed) {
      badgeCls = 'badge badge-err';
      badgeText = '已部署 · 不可重复部署';
      head = `<div class="alert alert-error">
        <div><strong>${where}已经部署了 frps / frpdeck 服务端，不可重复部署（未修改任何文件）</strong></div>
        <ul style="margin:6px 0 0;padding-left:18px">${conflicts.map((c) => `<li>${esc(c.message)}</li>`).join('')}</ul>
        <div class="muted" style="margin-top:8px;font-size:12px">如需接入管理请用账号密码登录或通过 SSH 注册新账号；如需重装请先通过 SSH 卸载回收旧部署。</div>
      </div>`;
      const df = readDeployForm();
      actions.push(`<button type="button" id="btn-scan-hub-login" class="btn btn-primary btn-sm">账号密码登录此服务器</button>`);
      actions.push(`<button type="button" id="btn-scan-hub-reg" class="btn btn-secondary btn-sm">SSH 注册账号</button>`);
      actions.push(`<button type="button" id="btn-scan-ssh-uninst" class="btn btn-danger btn-sm">前往 SSH 卸载回收</button>`);
    } else if (conflicts.length) {
      badgeCls = hard ? 'badge badge-err' : 'badge badge-warn';
      badgeText = hard ? `${conflicts.length} 项冲突，${hard} 项无法覆盖` : `${conflicts.length} 项冲突`;
      head = `<div class="alert alert-${hard ? 'error' : 'warn'}">
        <div><strong>${conflicts.length} 项会阻止部署</strong></div>
        <ul style="margin:6px 0 0;padding-left:18px">${conflicts.map((c) => `<li>${esc(c.message)}</li>`).join('')}</ul>
        ${hard ? `<div class="muted" style="margin-top:8px;font-size:12px">被其他程序占用的端口不能强制覆盖：请更换端口，或先在${where}停止占用端口的程序。</div>` : ''}
      </div>`;
      if (allowForce && !hard) {
        actions.push('<button type="button" id="btn-force-deploy" class="btn btn-danger btn-sm">仍然覆盖部署</button>');
      }
    } else if (scan.inPlace) {
      badgeCls = 'badge badge-info'; badgeText = '本工具部署，将就地更新';
      head = '<div class="alert alert-ok">这是本工具部署过的服务，本次部署会就地更新它。</div>';
    } else if (scan.existing) {
      badgeCls = 'badge badge-info'; badgeText = '已有 frps，不冲突';
      head = `<div class="alert alert-ok">${where}已有 frps，但与本次部署的服务名、端口、安装目录都不冲突，可以继续。</div>`;
    } else {
      head = `<div class="alert alert-ok">${where}尚未部署 frps / frpdeck-hub，可以直接部署。</div>`;
    }
    const notes = (scan.summary || []).filter((line) => line !== '未发现已有的 frps 服务端');
    const warnings = (scan.warnings || []).map((w) => `<div>· ${esc(w)}</div>`).join('');
    badge.className = badgeCls;
    badge.textContent = badgeText;
    $('#deploy-scan-body').innerHTML = `
      ${head}
      ${notes.length ? `<div class="mono" style="white-space:pre-wrap;font-size:12px;line-height:1.7">${esc(notes.join('\n'))}</div>` : ''}
      ${warnings ? `<div class="alert alert-warn" style="margin-top:12px">${warnings}</div>` : ''}
      <div class="muted" style="font-size:12px;margin-top:10px">${esc(scan.methods || '')}</div>
      ${actions.length ? `<div class="actions" style="margin-top:12px;flex-wrap:wrap;gap:8px">${actions.join('')}</div>` : ''}
    `;
    const df = readDeployForm();
    const bLogin = $('#btn-scan-hub-login');
    if (bLogin) bLogin.onclick = () => openHubLoginModal({ host: df.host, hubPort: df.hubPort || 7500, name: df.name });
    const bReg = $('#btn-scan-hub-reg');
    if (bReg) bReg.onclick = () => openHubRegisterModal({ host: df.host, sshPort: df.sshPort || 22, sshUser: df.sshUser || 'root', name: df.name, role: 'admin' });
    const bUninst = $('#btn-scan-ssh-uninst');
    if (bUninst) bUninst.onclick = () => openSSHUninstallModal({ host: df.host, sshPort: df.sshPort || 22, sshUser: df.sshUser || 'root' });
    card.classList.remove('hidden');
  }

  // "仍然覆盖部署" re-submits the form with force for exactly one attempt.
  let forceNext = false;
  document.addEventListener('click', (ev) => {
    if (ev.target && ev.target.id === 'btn-force-deploy') {
      forceNext = true;
      $('#deploy-form').requestSubmit();
    }
  });

  $('#btn-test-ssh').addEventListener('click', async () => {
    const body = readDeployForm();
    if (!body.local && !body.host) { toast('请先填写服务器 IP / 域名', 'err'); return; }
    const card = $('#deploy-scan-card');
    const badge = $('#deploy-scan-badge');
    const panel = $('#deploy-scan-body');
    card.classList.remove('hidden');
    badge.className = 'badge badge-info';
    badge.textContent = body.local ? '探查本机中...' : '连接并探查中...';
    panel.innerHTML = body.local
      ? '<div class="muted">正在只读探查本机（不修改任何内容）...</div>'
      : '<div class="muted">正在连接 SSH，并只读探查目标机（不修改任何内容）...</div>';
    try {
      const info = await api('/api/v1/deploy/test-ssh', { method: 'POST', body });
      const systemd = info.hasSystemd ? '可用' : '不可用';
      toast(body.local
        ? `本机：${info.os}/${info.arch}，systemd=${systemd}`
        : `SSH 连接成功：${info.user}@${body.host} (${info.os}/${info.arch}, systemd=${systemd})`, 'ok');
      if (info.scan) {
        showScan(info.scan);
      } else if (info.scanError) {
        badge.className = 'badge badge-warn';
        badge.textContent = '探查失败';
        panel.innerHTML = `<div class="alert alert-warn">${body.local ? '探查本机上的 frps 失败' : `SSH 连接正常，但探查目标机上的 frps 失败`}：${esc(info.scanError)}</div>`;
      } else {
        badge.className = 'badge badge-subtle';
        badge.textContent = '未探查';
        panel.innerHTML = `<div class="alert alert-warn">${body.local ? '本机' : '目标机'}没有 systemd，未做探查；一键部署仅支持带 systemd 的 Linux。</div>`;
      }
    } catch (err) {
      badge.className = 'badge badge-err';
      badge.textContent = body.local ? '探查失败' : '连接失败';
      panel.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  });

  $('#deploy-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const formState = readDeployForm();
    if (formState.restoreMode && !formState.backupId) {
      toast('请先选择一份本地备份，或点击「导入备份文件」选择 .json / frps.toml 文件', 'err');
      return;
    }
    const body = { ...formState, async: true };
    if (forceNext) body.force = true;
    forceNext = false;
    const logEl = $('#deploy-log');
    const badge = $('#deploy-job-badge');
    const submitBtn = $('#btn-deploy-submit');
    $('#deploy-result-card').classList.add('hidden');
    $('#deploy-scan-card').classList.add('hidden');
    logEl.textContent = '';
    badge.className = 'badge badge-info';
    badge.textContent = '部署中...';
    submitBtn.disabled = true;

    try {
      const { jobId } = await api('/api/v1/deploy/server', { method: 'POST', body });
      let finished = false;
      const finishJob = (d) => {
        if (finished) return;
        finished = true;
        submitBtn.disabled = false;
        if (d.status === 'success' && d.result) {
          badge.className = 'badge badge-ok';
          badge.textContent = '部署成功';
          state.lastDeployResult = d.result;
          renderDeployResult(d.result);
          loadNodes();
          toast('FRP 服务端部署完成并已自动纳管', 'ok');
        } else {
          badge.className = 'badge badge-err';
          badge.textContent = '部署失败';
          logEl.textContent += '\n[ERROR] ' + (d.error || '未知错误') + '\n';
          logEl.scrollTop = logEl.scrollHeight;
          if (d.details && d.details.scan) {
            // The deploy stopped on an existing frps before touching the target.
            showScan(d.details.scan, { allowForce: true });
            const where = d.details.scan.local ? '本机' : '目标机';
            toast(`${where}已有 frps 或端口被占用，部署已中止（未修改${where}）`, 'err');
          } else {
            toast('部署失败: ' + (d.error || ''), 'err');
          }
        }
      };

      const pollJob = async () => {
        while (!finished) {
          await new Promise((r) => setTimeout(r, 1200));
          if (finished) return;
          try {
            const job = await api(`/api/v1/deploy/jobs/${encodeURIComponent(jobId)}`);
            if (Array.isArray(job.logs) && job.logs.length) {
              logEl.textContent = job.logs.join('\n') + '\n';
              logEl.scrollTop = logEl.scrollHeight;
            }
            if (job.status !== 'running') {
              finishJob(job);
              return;
            }
          } catch (pollErr) {
            finishJob({ status: 'failed', error: pollErr.message });
            return;
          }
        }
      };

      const es = new EventSource(`/api/v1/deploy/jobs/${encodeURIComponent(jobId)}/stream`);
      es.addEventListener('log', (ev) => {
        const d = JSON.parse(ev.data);
        logEl.textContent += d.line + '\n';
        logEl.scrollTop = logEl.scrollHeight;
      });
      es.addEventListener('done', (ev) => {
        es.close();
        finishJob(JSON.parse(ev.data));
      });
      es.onerror = () => {
        es.close();
        if (!finished) {
          pollJob();
        }
      };
    } catch (err) {
      submitBtn.disabled = false;
      badge.className = 'badge badge-err';
      badge.textContent = '提交失败';
      toast(err.message, 'err');
    }
  });

  function renderDeployResult(r) {
    $('#deploy-result-card').classList.remove('hidden');
    if (r.hubEnabled) {
      const regUser = r.registeredUser;
      const restored = !!r.restoredFromBackup;
      const regRoleLabel = regUser ? (regUser.role === 'admin' ? '管理员 (可配置服务器)' : '普通用户') : '';
      const acctVal = regUser
        ? `${regUser.username} · ${regRoleLabel}`
        : (restored
          ? `已从备份 ${r.restoredFromBackup} 原样恢复 ${r.restoredUserCount || 0} 个账号（原账密直接可用）`
          : '尚未注册（点下方按钮通过 SSH 注册）');
      $('#deploy-result-body').innerHTML = `
        <div class="alert ${r.healthOk ? 'alert-ok' : 'alert-warn'}">${esc(r.healthNote || '')}</div>
        <div class="kv-grid">
          <div class="kv-item"><span class="kv-label">服务器地址</span><span class="kv-value">${esc(r.host)}:${r.bindPort}</span></div>
          <div class="kv-item"><span class="kv-label">Hub 管理地址</span><span class="kv-value">${esc(r.hubUrl || '')}</span></div>
          <div class="kv-item"><span class="kv-label">账号状态</span><span class="kv-value">${esc(acctVal)}</span></div>
          <div class="kv-item"><span class="kv-label">FRP 版本</span><span class="kv-value">v${esc(r.frpVersion)}</span></div>
          <div class="kv-item"><span class="kv-label">服务名称</span><span class="kv-value">${esc(r.serviceName)} / ${esc(r.hubServiceName || '')}</span></div>
          <div class="kv-item"><span class="kv-label">TLS 证书指纹</span><span class="kv-value" style="font-size:11px;word-break:break-all">${esc(r.hubCertFingerprint || '-')}</span></div>
        </div>
        <div class="muted" style="font-size:12px;margin-bottom:12px">安全组需放行端口：${esc((r.portsToOpen || []).join(' · '))}</div>
        <div class="actions">
          ${regUser
            ? '<button type="button" class="btn btn-primary btn-sm" id="btn-goto-deployed-node">前往管理此服务端</button>'
            : (restored
              ? '<button type="button" class="btn btn-primary btn-sm" id="btn-login-restored-node">使用原账号密码登录</button><button type="button" class="btn btn-secondary btn-sm" id="btn-goto-deployed-node">前往节点列表</button>'
              : '<button type="button" class="btn btn-primary btn-sm" id="btn-register-from-deploy">立即通过 SSH 注册管理员账号</button><button type="button" class="btn btn-secondary btn-sm" id="btn-goto-deployed-node">前往节点列表</button>')}
          ${(regUser || restored) ? '<button type="button" class="btn btn-secondary btn-sm" id="btn-register-from-deploy">通过 SSH 注册其他账号</button>' : ''}
        </div>
      `;
      const loginRestoredBtn = $('#btn-login-restored-node');
      if (loginRestoredBtn) {
        loginRestoredBtn.onclick = () => openHubLoginModal({
          nodeId: r.nodeId,
          host: r.host,
          hubPort: r.hubPort || 7500,
          name: r.name,
          certFingerprint: r.hubCertFingerprint || '',
        });
      }
      const regBtn = $('#btn-register-from-deploy');
      if (regBtn) {
        const df = readDeployForm();
        regBtn.onclick = () => openHubRegisterModal({
          nodeId: r.nodeId,
          host: r.host,
          sshPort: df.sshPort || 22,
          sshUser: df.sshUser || 'root',
          name: r.name,
          role: (regUser || restored) ? 'user' : 'admin',
        });
      }
      $('#btn-goto-deployed-node').onclick = () => { switchView('nodes'); openNodeDetail(r.nodeId); };
      return;
    }

    const scanNotes = [];
    if (r.forced) {
      scanNotes.push(`<div class="alert alert-warn">已覆盖部署：与本次部署冲突的旧 frps 已停用，被替换的文件备份在 ${esc(r.backupDir || '安装目录下的 backup-<时间>/')}。</div>`);
    } else if (r.inPlace) {
      scanNotes.push('<div class="alert alert-ok">这是本工具之前部署的服务，本次已就地更新。</div>');
    } else if (r.coexisting) {
      scanNotes.push(`<div class="alert alert-ok">${r.local ? '本机' : '目标机'}上原有的 frps 与本次部署不冲突，已保留。</div>`);
    }
    $('#deploy-result-body').innerHTML = `
      ${scanNotes.join('')}
      <div class="alert ${r.healthOk ? 'alert-ok' : 'alert-warn'}">${esc(r.healthNote || '')}</div>
      <div class="kv-grid">
        <div class="kv-item"><span class="kv-label">服务器地址</span><span class="kv-value">${esc(r.host)}:${r.bindPort}</span></div>
        <div class="kv-item"><span class="kv-label">认证 Token</span><span class="kv-value">${esc(r.token)}</span></div>
        <div class="kv-item"><span class="kv-label">Dashboard 地址</span><span class="kv-value"><a href="${esc(r.dashboardUrl)}" target="_blank" style="color:var(--accent)">${esc(r.dashboardUrl)}</a></span></div>
        <div class="kv-item"><span class="kv-label">Dashboard 账密</span><span class="kv-value">${esc(r.dashboardUser)} / ${esc(r.dashboardPassword)}</span></div>
        <div class="kv-item"><span class="kv-label">FRP 版本</span><span class="kv-value">v${esc(r.frpVersion)}</span></div>
        <div class="kv-item"><span class="kv-label">配置文件</span><span class="kv-value">${esc(r.configPath)}</span></div>
      </div>
      <div class="muted" style="font-size:12px;margin-bottom:12px">安全组需放行端口：${esc((r.portsToOpen || []).join(' · '))}</div>
      <div class="actions">
        <button class="btn btn-primary btn-sm" id="btn-goto-deployed-node">前往管理此服务端</button>
        <button class="btn btn-secondary btn-sm" id="btn-create-client-from-deploy">立即创建客户端穿透</button>
      </div>
    `;
    $('#btn-goto-deployed-node').onclick = () => { switchView('nodes'); openNodeDetail(r.nodeId); };
    $('#btn-create-client-from-deploy').onclick = () => { switchView('clients'); openCreateClientModal(r.nodeId); };
  }

  $('#btn-copy-deploy-result').addEventListener('click', () => {
    const r = state.lastDeployResult;
    if (!r) return;
    if (r.hubEnabled) {
      copyText([
        `节点名称: ${r.name}`,
        `服务端地址: ${r.host}:${r.bindPort}`,
        `Hub 地址: ${r.hubUrl}`,
        `初始账号: ${r.registeredUser ? `${r.registeredUser.username} (${r.registeredUser.role})` : '尚未注册'}`,
        `TLS 指纹: ${r.hubCertFingerprint}`,
        `FRP 版本: v${r.frpVersion}`,
        `需放行端口: ${(r.portsToOpen || []).join(', ')}`,
      ].join('\n'));
      return;
    }
    copyText([
      `节点名称: ${r.name}`,
      `服务端地址: ${r.host}:${r.bindPort}`,
      `认证 Token: ${r.token}`,
      `Dashboard: ${r.dashboardUrl}`,
      `Dashboard 账号: ${r.dashboardUser}`,
      `Dashboard 密码: ${r.dashboardPassword}`,
      `FRP 版本: v${r.frpVersion}`,
      `需放行端口: ${(r.portsToOpen || []).join(', ')}`,
    ].join('\n'));
  });

  // ---------- Clients ----------
  async function loadClients() {
    try {
      state.clients = await api('/api/v1/clients');
      $('#nav-client-count').textContent = state.clients.length;
      renderClients();
      renderHeroSummary();
    } catch (err) { toast(err.message, 'err'); }
  }

  function renderClients() {
    const wrap = $('#clients-list');
    $('#clients-empty').classList.toggle('hidden', state.clients.length > 0);
    wrap.innerHTML = state.clients.map((c) => {
      const running = c.builtin?.running;
      const localInstalled = c.localService?.installed;
      const localActive = c.localService?.active;
      const statusMap = {};
      (c.builtin?.proxies || []).forEach((p) => { statusMap[p.name] = p; });

      return `
      <div class="card">
        <div class="card-head">
          <div>
            <div class="row-gap">
              <strong>${esc(c.name)}</strong>
              ${c.user ? `<span class="badge badge-info">Hub 账号: ${esc(c.user)}</span>` : ''}
              <span class="badge ${running ? 'badge-ok' : 'badge-subtle'}">内置客户端: ${running ? '运行中 (PID ' + c.builtin.pid + ')' : '未启动'}</span>
              ${localInstalled ? `<span class="badge ${localActive ? 'badge-info' : 'badge-warn'}">本机 systemd (${esc(c.localService.mode)}): ${esc(c.localService.activeState || 'installed')}</span>` : ''}
            </div>
            <div class="muted mono" style="font-size:12px;margin-top:4px">
              服务端 ${esc(c.serverAddr)}:${c.serverPort} ${c.tlsEnable ? '· TLS' : ''} · ID: ${esc(c.id)}
            </div>
          </div>
          <div class="actions">
            ${running
              ? `<button class="btn btn-secondary btn-sm" data-c-act="reload" data-cid="${esc(c.id)}">热重载</button>
                 <button class="btn btn-danger btn-sm" data-c-act="stop" data-cid="${esc(c.id)}">停止内置</button>`
              : `<button class="btn btn-primary btn-sm" data-c-act="start" data-cid="${esc(c.id)}">启动内置客户端</button>`}
            <button class="btn btn-secondary btn-sm" data-c-act="add-proxy" data-cid="${esc(c.id)}">+ 添加隧道</button>
            <button class="btn btn-secondary btn-sm" data-c-act="add-visitor" data-cid="${esc(c.id)}">+ 访问器</button>
            <button class="btn btn-secondary btn-sm" data-c-act="logs" data-cid="${esc(c.id)}">日志</button>
            <button class="btn btn-secondary btn-sm" data-c-act="toml" data-cid="${esc(c.id)}">frpc.toml</button>
            <button class="btn btn-secondary btn-sm" data-c-act="deploy-local" data-cid="${esc(c.id)}">${localInstalled ? '本机服务管理' : '部署到本机服务'}</button>
            <button class="btn btn-ghost btn-sm" data-c-act="delete" data-cid="${esc(c.id)}">删除</button>
          </div>
        </div>

        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr><th>隧道名称</th><th>类型</th><th>本地目标</th><th>远程暴露 / 域名</th><th>运行状态</th><th>操作</th></tr>
            </thead>
            <tbody>
              ${c.proxies.length ? c.proxies.map((p) => {
                const live = statusMap[p.name];
                let remote = '-';
                if (p.type === 'tcp' || p.type === 'udp') remote = `${c.serverAddr}:${p.remotePort}`;
                else if (p.type === 'http' || p.type === 'https') remote = (p.customDomains || []).join(', ') || p.subdomain || '-';
                else remote = `secret (${p.type})`;
                const stBadge = live
                  ? `<span class="badge ${live.status === 'running' ? 'badge-ok' : 'badge-err'}">${esc(live.status)}${live.err ? ': ' + esc(live.err) : ''}</span>`
                  : `<span class="badge badge-subtle">-</span>`;
                return `<tr>
                  <td class="mono">${esc(p.name)}</td>
                  <td><span class="badge badge-info">${esc(p.type)}</span></td>
                  <td class="mono">${esc(p.localIp || '127.0.0.1')}:${p.localPort}</td>
                  <td class="mono">${esc(remote)}</td>
                  <td>${stBadge}</td>
                  <td>
                    <button class="btn btn-ghost btn-xs" data-copy-addr="${esc(remote)}">复制地址</button>
                    <button class="btn btn-ghost btn-xs" data-rm-proxy="${esc(p.name)}" data-cid="${esc(c.id)}">删除</button>
                  </td>
                </tr>`;
              }).join('') : `<tr><td colspan="6" class="muted">暂无隧道规则，点击右上角「+ 添加隧道」开始内网穿透</td></tr>`}
            </tbody>
          </table>
        </div>
        ${(c.visitors && c.visitors.length) ? `
        <div class="table-wrap mt-20">
          <table class="table">
            <thead>
              <tr><th>访问器 (Visitor)</th><th>类型</th><th>目标隧道 (serverName)</th><th>本地监听</th><th>操作</th></tr>
            </thead>
            <tbody>
              ${c.visitors.map((v) => {
                const listen = `${v.bindAddr || '127.0.0.1'}:${v.bindPort}`;
                return `<tr>
                  <td class="mono">${esc(v.name)}</td>
                  <td><span class="badge badge-info">${esc(v.type)}</span></td>
                  <td class="mono">${esc(v.serverName)}</td>
                  <td class="mono">${esc(listen)}</td>
                  <td>
                    <button class="btn btn-ghost btn-xs" data-copy-addr="${esc(listen)}">复制监听</button>
                    <button class="btn btn-ghost btn-xs" data-rm-visitor="${esc(v.name)}" data-cid="${esc(c.id)}">删除</button>
                  </td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>` : ''}
      </div>`;
    }).join('');

    $$('[data-copy-addr]', wrap).forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyAddr)));
    $$('[data-rm-proxy]', wrap).forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/clients/${encodeURIComponent(b.dataset.cid)}/proxies/${encodeURIComponent(b.dataset.rmProxy)}`, { method: 'DELETE' });
        toast('隧道已删除', 'ok');
        loadClients();
      } catch (err) { toast(err.message, 'err'); }
    }));
    $$('[data-rm-visitor]', wrap).forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/clients/${encodeURIComponent(b.dataset.cid)}/visitors/${encodeURIComponent(b.dataset.rmVisitor)}`, { method: 'DELETE' });
        toast('访问器已删除', 'ok');
        loadClients();
      } catch (err) { toast(err.message, 'err'); }
    }));
    $$('[data-c-act]', wrap).forEach((b) => b.addEventListener('click', () => handleClientAction(b.dataset.cAct, b.dataset.cid)));
  }

  async function handleClientAction(act, cid) {
    const client = state.clients.find((x) => x.id === cid);
    try {
      if (act === 'start') {
        toast('正在准备 frpc 并启动...', 'info');
        await api(`/api/v1/clients/${encodeURIComponent(cid)}/start`, { method: 'POST' });
        toast('内置客户端已启动', 'ok');
        loadClients();
      } else if (act === 'stop') {
        await api(`/api/v1/clients/${encodeURIComponent(cid)}/stop`, { method: 'POST' });
        toast('内置客户端已停止', 'ok');
        loadClients();
      } else if (act === 'reload') {
        await api(`/api/v1/clients/${encodeURIComponent(cid)}/reload`, { method: 'POST' });
        toast('已热重载隧道配置', 'ok');
        loadClients();
      } else if (act === 'add-proxy') {
        const form = $('#proxy-form');
        form.reset();
        form.elements.clientId.value = cid;
        updateProxyFields('tcp');
        openModal('#modal-proxy');
      } else if (act === 'add-visitor') {
        const form = $('#visitor-form');
        form.reset();
        form.elements.clientId.value = cid;
        openModal('#modal-visitor');
      } else if (act === 'logs') {
        const res = await api(`/api/v1/clients/${encodeURIComponent(cid)}/logs?lines=120`);
        showViewer(`内置客户端日志 · ${client?.name || cid}`, res.logs || '(暂无日志)');
      } else if (act === 'toml') {
        const res = await api(`/api/v1/clients/${encodeURIComponent(cid)}/toml`);
        showViewer(`frpc.toml · ${client?.name || cid}`, res.toml);
      } else if (act === 'deploy-local') {
        openLocalDeployDialog(client);
      } else if (act === 'delete') {
        if (!confirm(`确定删除客户端配置「${client?.name}」吗？（会先停止内置 frpc 进程）`)) return;
        await api(`/api/v1/clients/${encodeURIComponent(cid)}`, { method: 'DELETE' });
        toast('客户端已删除', 'ok');
        loadClients();
      }
    } catch (err) { toast(err.message, 'err'); }
  }

  function openLocalDeployDialog(c) {
    const ls = c.localService || {};
    const html = `
      <p class="muted">将 <strong>${esc(c.name)}</strong> 的 frpc 二进制与配置固化安装到本机 Linux systemd 服务，关闭 frpdeck 后依然后台运行并开机自启。</p>
      ${ls.installed ? `
        <div class="alert alert-ok">
          已安装：<strong>${esc(ls.serviceName)}.service</strong>（模式：${esc(ls.mode)}，状态：${esc(ls.activeState)}）<br>
          <span class="mono" style="font-size:12px">配置：${esc(ls.configPath)}</span>
        </div>
        <div class="actions mb-12">
          <button class="btn btn-primary btn-sm" data-ls-act="sync">推送最新隧道配置并重启</button>
          <button class="btn btn-secondary btn-sm" data-ls-act="restart">重启服务</button>
          <button class="btn btn-secondary btn-sm" data-ls-act="start">启动</button>
          <button class="btn btn-secondary btn-sm" data-ls-act="stop">停止</button>
          <button class="btn btn-danger btn-sm" data-ls-act="uninstall">卸载本机服务</button>
        </div>
        ${ls.detail ? `<pre class="console">${esc(ls.detail)}</pre>` : ''}
      ` : `
        <form id="local-deploy-form">
          <div class="form-grid">
            <label class="field">
              <span>安装模式</span>
              <select name="mode">
                <option value="user">用户级 systemd (--user，免 root 推荐)</option>
                <option value="system">系统级 systemd (/etc/systemd/system，需 sudo)</option>
              </select>
            </label>
            <label class="field">
              <span>systemd 服务名（可选）</span>
              <input name="serviceName" placeholder="自动生成 frpc-${esc(c.name)}">
            </label>
          </div>
          <label class="field">
            <span>sudo 密码（仅系统级模式且非免密时需要）</span>
            <input name="sudoPassword" type="password" placeholder="用户级模式留空">
          </label>
          <div class="actions mt-20">
            <button type="submit" class="btn btn-primary">一键部署到本机 systemd</button>
            <a class="btn btn-secondary" href="/api/v1/clients/${encodeURIComponent(c.id)}/install.sh" download>下载独立安装脚本 (给其他 Linux 机器)</a>
          </div>
        </form>
      `}
      ${ls.installed ? `<div class="mt-20"><a class="btn btn-secondary btn-sm" href="/api/v1/clients/${encodeURIComponent(c.id)}/install.sh" download>下载跨机独立安装脚本 install-frpc.sh</a></div>` : ''}
    `;
    showViewer(`本机客户端部署 · ${c.name}`, html, true);

    const form = $('#local-deploy-form');
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        try {
          toast('正在部署本机 systemd 服务...', 'info');
          const res = await api(`/api/v1/clients/${encodeURIComponent(c.id)}/deploy-local`, {
            method: 'POST',
            body: {
              mode: fd.get('mode'),
              serviceName: fd.get('serviceName').trim(),
              sudoPassword: fd.get('sudoPassword'),
            },
          });
          toast(`本机部署成功: ${res.serviceName}.service (${res.activeState})`, 'ok');
          closeModals();
          loadClients();
        } catch (err) { toast(err.message, 'err'); }
      };
    }

    $$('[data-ls-act]', $('#viewer-body')).forEach((b) => {
      b.onclick = async () => {
        const act = b.dataset.lsAct;
        if (act === 'uninstall' && !confirm('确定停止并卸载本机 systemd 服务吗？')) return;
        let sudoPassword = '';
        if (ls.mode === 'system') sudoPassword = prompt('如非免密 sudo，请输入本机 sudo 密码（免密直接点确定）：') || '';
        try {
          await api(`/api/v1/clients/${encodeURIComponent(c.id)}/local/${act}`, { method: 'POST', body: { sudoPassword } });
          toast(`本机服务 ${act} 完成`, 'ok');
          closeModals();
          loadClients();
        } catch (err) { toast(err.message, 'err'); }
      };
    });
  }

  function openCreateClientModal(preselectNodeId = '') {
    const form = $('#client-form');
    form.reset();
    const sel = $('#cf-node-select');
    sel.innerHTML = `<option value="">（手动填写服务端信息）</option>` +
      state.nodes.map((n) => {
        const tag = n.hubEnabled
          ? (n.hubLoggedIn ? ` · Hub账号: ${n.hubUsername}` : ' · 未登录')
          : '';
        return `<option value="${esc(n.id)}">${esc(n.name)} (${esc(n.host)}:${n.bindPort}${esc(tag)})</option>`;
      }).join('');
    if (preselectNodeId) {
      sel.value = preselectNodeId;
      applySelectedNodeDefaults(preselectNodeId);
    }
    openModal('#modal-client');
  }

  function applySelectedNodeDefaults(nodeId) {
    const n = state.nodes.find((x) => x.id === nodeId);
    const form = $('#client-form');
    if (n) {
      form.elements.serverAddr.value = n.host;
      form.elements.serverPort.value = n.bindPort;
      form.elements.tlsEnable.checked = !!n.tlsOnly;
    }
  }
  $('#cf-node-select').addEventListener('change', (e) => applySelectedNodeDefaults(e.target.value));
  $('#btn-new-client').addEventListener('click', () => openCreateClientModal());
  $('#btn-new-client-empty').addEventListener('click', () => openCreateClientModal());

  $('#client-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/clients', {
        method: 'POST',
        body: {
          name: fd.get('name').trim(),
          nodeId: fd.get('nodeId'),
          serverAddr: fd.get('serverAddr').trim(),
          serverPort: Number(fd.get('serverPort')) || 7000,
          token: fd.get('token').trim(),
          frpVersion: fd.get('frpVersion').trim(),
          tlsEnable: fd.get('tlsEnable') === 'on',
          autoStart: fd.get('autoStart') === 'on',
          proxies: [],
        },
      });
      closeModals();
      toast('客户端创建成功', 'ok');
      loadClients();
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#visitor-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const cid = fd.get('clientId');
    try {
      await api(`/api/v1/clients/${encodeURIComponent(cid)}/visitors`, {
        method: 'POST',
        body: {
          name: fd.get('name').trim(),
          type: fd.get('type'),
          serverName: fd.get('serverName').trim(),
          secretKey: fd.get('secretKey').trim(),
          bindAddr: fd.get('bindAddr').trim() || '127.0.0.1',
          bindPort: Number(fd.get('bindPort')),
        },
      });
      closeModals();
      toast('访问器已添加', 'ok');
      loadClients();
    } catch (err) { toast(err.message, 'err'); }
  });

  function updateProxyFields(type) {
    $$('[data-only]', $('#proxy-form')).forEach((el) => {
      const types = el.dataset.only.split(',');
      el.classList.toggle('hidden', !types.includes(type));
    });
  }
  $('#proxy-form select[name="type"]').addEventListener('change', (e) => updateProxyFields(e.target.value));

  $$('[data-tpl]', $('#proxy-form')).forEach((b) => {
    b.addEventListener('click', () => {
      const f = $('#proxy-form').elements;
      const tpl = b.dataset.tpl;
      if (tpl === 'ssh') {
        f.name.value = 'ssh-' + Math.floor(100 + Math.random() * 900);
        f.type.value = 'tcp'; f.localPort.value = 22; f.remotePort.value = 20022;
      } else if (tpl === 'web') {
        f.name.value = 'web-dev'; f.type.value = 'tcp'; f.localPort.value = 3000; f.remotePort.value = 23000;
      } else if (tpl === 'http') {
        f.name.value = 'http-app'; f.type.value = 'http'; f.localPort.value = 8080; f.customDomains.value = 'app.example.com';
      } else if (tpl === 'stcp') {
        f.name.value = 'secret-ssh'; f.type.value = 'stcp'; f.localPort.value = 22; f.secretKey.value = 'change-me-secret';
      }
      updateProxyFields(f.type.value);
    });
  });

  $('#proxy-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const cid = fd.get('clientId');
    const domains = fd.get('customDomains').split(',').map((s) => s.trim()).filter(Boolean);
    try {
      await api(`/api/v1/clients/${encodeURIComponent(cid)}/proxies`, {
        method: 'POST',
        body: {
          name: fd.get('name').trim(),
          type: fd.get('type'),
          localIp: fd.get('localIp').trim() || '127.0.0.1',
          localPort: Number(fd.get('localPort')),
          remotePort: Number(fd.get('remotePort')) || 0,
          customDomains: domains,
          subdomain: fd.get('subdomain').trim(),
          secretKey: fd.get('secretKey').trim(),
        },
      });
      closeModals();
      toast('隧道已添加', 'ok');
      loadClients();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- Settings ----------
  async function loadSettings() {
    try {
      const [set, tok] = await Promise.all([api('/api/v1/settings'), api('/api/v1/auth/token')]);
      const f = $('#settings-form').elements;
      f.frpVersion.value = set.frpVersion || '';
      f.mirror.value = set.mirror || '';
      $('#api-token-input').value = tok.token || '';
    } catch (err) { toast(err.message, 'err'); }
  }

  $('#settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/settings', {
        method: 'PUT',
        body: { frpVersion: fd.get('frpVersion').trim(), mirror: fd.get('mirror').trim() },
      });
      toast('设置已保存', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/auth/password', {
        method: 'POST',
        body: { oldPassword: fd.get('oldPassword'), newPassword: fd.get('newPassword') },
      });
      e.target.reset();
      toast('管理员密码已更新', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#btn-copy-token').addEventListener('click', () => copyText($('#api-token-input').value));

  // ---------- Bootstrap ----------
  (async () => {
    try {
      const st = await api('/api/v1/auth/status');
      if (st.authenticated) {
        await enterApp();
      } else {
        showAuthGate(st.initialized);
      }
    } catch (err) {
      showAuthGate(true);
      toast(err.message, 'err');
    }
  })();
})();
