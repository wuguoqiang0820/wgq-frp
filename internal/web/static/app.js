(() => {
  'use strict';

  const state = {
    nodes: [],
    clients: [],
    selectedNodeId: null,
    configLoadedNodeId: null,
    lastDeployResult: null,
    authInitialized: false,
  };

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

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
      throw new Error(data.error || `请求失败 (${res.status})`);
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
    await Promise.all([loadNodes(), loadClients(), loadSettings()]);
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

  // ---------- Nodes ----------
  async function loadNodes() {
    try {
      state.nodes = await api('/api/v1/nodes');
      $('#nav-node-count').textContent = state.nodes.length;
      renderNodes();
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  function renderNodes() {
    const grid = $('#nodes-grid');
    $('#nodes-empty').classList.toggle('hidden', state.nodes.length > 0);
    grid.innerHTML = state.nodes.map((n) => `
      <div class="card node-card ${state.selectedNodeId === n.id ? 'selected' : ''}" data-node-id="${esc(n.id)}">
        <div class="card-head">
          <div>
            <strong>${esc(n.name)}</strong>
            <div class="muted mono" style="font-size:12px">${esc(n.host)}:${n.bindPort}</div>
          </div>
          <span class="badge ${n.hasSsh ? 'badge-info' : 'badge-subtle'}">${n.hasSsh ? 'SSH + API' : 'Dashboard'}</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><span class="kv-label">Dashboard</span><span class="kv-value">:${n.dashboardPort} (${esc(n.dashboardUser)})</span></div>
          <div class="kv-item"><span class="kv-label">版本</span><span class="kv-value">${esc(n.frpVersion || '-')}</span></div>
          <div class="kv-item"><span class="kv-label">服务名</span><span class="kv-value">${esc(n.serviceName || 'frps')}</span></div>
          <div class="kv-item"><span class="kv-label">端口段</span><span class="kv-value">${esc(n.allowPorts || '不限制')}</span></div>
        </div>
        <div class="actions">
          <button class="btn btn-primary btn-sm" data-open-node="${esc(n.id)}">进入管理</button>
          <button class="btn btn-ghost btn-sm" data-del-node="${esc(n.id)}">移除记录</button>
        </div>
      </div>
    `).join('');

    $$('[data-open-node]', grid).forEach((b) =>
      b.addEventListener('click', (e) => { e.stopPropagation(); openNodeDetail(b.dataset.openNode); })
    );
    $$('.node-card', grid).forEach((c) =>
      c.addEventListener('click', () => openNodeDetail(c.dataset.nodeId))
    );
    $$('[data-del-node]', grid).forEach((b) =>
      b.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (!confirm('仅从本地管理器移除该节点记录（不会卸载远端 frps）。确认移除？')) return;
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

  function switchNodeTab(target) {
    $$('[data-nd-tab]').forEach((t) => t.classList.toggle('active', t.dataset.ndTab === target));
    $$('#node-detail .tab-pane').forEach((p) => p.classList.toggle('hidden', p.id !== `nd-tab-${target}`));
    if (target === 'config' && state.selectedNodeId) loadNodeConfig();
  }

  async function openNodeDetail(id) {
    const isSwitch = state.selectedNodeId !== id;
    state.selectedNodeId = id;
    if (isSwitch) {
      state.configLoadedNodeId = null;
      $('#nd-cfg-editor').value = '';
      $('#nd-save-cfg').disabled = true;
      $('#nd-ops-output').textContent = '点击上方按钮通过 SSH 查看 frps 状态或日志...';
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
      $('#nd-title').textContent = n.name;
      $('#nd-subtitle').textContent = `${n.host}:${n.bindPort}  ·  Dashboard ${n.dashboardUrl}  ·  ID: ${n.id}`;

      const badge = $('#nd-status-badge');
      if (ov.online) {
        badge.className = 'badge badge-ok';
        badge.textContent = `在线 · v${ov.serverInfo?.version || n.frpVersion || ''}`;
      } else {
        badge.className = 'badge badge-err';
        badge.textContent = 'Dashboard 离线 / 不可达';
        $('#nd-alert').textContent = ov.error || '无法访问 Dashboard API，请检查安全组端口或通过 SSH 查看日志。';
        $('#nd-alert').classList.remove('hidden');
      }

      const info = ov.serverInfo || {};
      $('#nd-stats').innerHTML = [
        ['客户端连接数', info.clientCounts ?? '-'],
        ['当前连接', info.curConns ?? '-'],
        ['隧道总数', ov.proxies.length],
        ['累计入站流量', ov.online ? formatBytes(info.totalTrafficIn) : '-'],
        ['累计出站流量', ov.online ? formatBytes(info.totalTrafficOut) : '-'],
        ['允许端口段', info.allowPortsStr || n.allowPorts || '不限制'],
      ].map(([k, v]) => `<div class="stat-box"><div class="stat-label">${k}</div><div class="stat-val">${esc(v)}</div></div>`).join('');

      const usedPorts = Object.keys(ov.usedPorts || {}).sort((a, b) => Number(a) - Number(b));
      $('#nd-ports-summary').textContent = usedPorts.length ? `已占用远程端口：${usedPorts.join(', ')}` : '暂无已占用的远程端口';

      const ptb = $('#nd-proxies-tbody');
      ptb.innerHTML = ov.proxies.length ? ov.proxies.map((p) => {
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
      ctb.innerHTML = ov.clients.length ? ov.clients.map((c) => `<tr>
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
      serviceName: fd.get('serviceName').trim(),
      installDir: fd.get('installDir').trim(),
      dashboardTls: fd.get('dashboardTls') === 'on',
      tlsOnly: fd.get('tlsOnly') === 'on',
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
      if (act === 'uninstall' && !confirm('确定通过 SSH 停止并彻底卸载远端服务器上的 frps 吗？')) return;
      $('#nd-ops-output').textContent = `正在通过 SSH 执行 ${act} ...`;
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

  $('#nd-fetch-logs').addEventListener('click', async () => {
    if (!state.selectedNodeId) return;
    $('#nd-ops-output').textContent = '正在拉取远端 frps 日志...';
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

  // Login Existing Node Modal
  const openLoginModal = () => { $('#login-node-form').reset(); openModal('#modal-login-node'); };
  $('#btn-open-login-node').addEventListener('click', openLoginModal);
  $('#btn-open-login-node-empty').addEventListener('click', openLoginModal);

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
      dashboardTls: fd.get('dashboardTls') === 'on',
    };
    try {
      const res = await api('/api/v1/nodes/login', { method: 'POST', body });
      closeModals();
      toast('已登录并纳管服务端节点', 'ok');
      await loadNodes();
      openNodeDetail(res.node.id);
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- Deploy Server ----------
  function readDeployForm() {
    const fd = new FormData($('#deploy-form'));
    return {
      name: fd.get('name').trim(),
      host: fd.get('host').trim(),
      sshPort: Number(fd.get('sshPort')) || 22,
      sshUser: fd.get('sshUser').trim() || 'root',
      sshPassword: fd.get('sshPassword'),
      sudoPassword: fd.get('sudoPassword'),
      sshKey: fd.get('sshKey').trim(),
      sshInsecure: fd.get('sshInsecure') === 'on',
      saveSsh: fd.get('saveSsh') === 'on',
      bindPort: Number(fd.get('bindPort')) || 7000,
      dashboardPort: Number(fd.get('dashboardPort')) || 7500,
      dashboardUser: fd.get('dashboardUser').trim() || 'admin',
      dashboardPassword: fd.get('dashboardPassword').trim(),
      token: fd.get('token').trim(),
      allowPorts: fd.get('allowPorts').trim(),
      vhostHttpPort: Number(fd.get('vhostHttpPort')) || 0,
      vhostHttpsPort: Number(fd.get('vhostHttpsPort')) || 0,
      subdomainHost: fd.get('subdomainHost').trim(),
      frpVersion: fd.get('frpVersion').trim(),
      openFirewall: fd.get('openFirewall') === 'on',
      tlsOnly: fd.get('tlsOnly') === 'on',
    };
  }

  $('#btn-test-ssh').addEventListener('click', async () => {
    const body = readDeployForm();
    if (!body.host) { toast('请先填写服务器 IP / 域名', 'err'); return; }
    try {
      const info = await api('/api/v1/deploy/test-ssh', { method: 'POST', body });
      toast(`SSH 连接成功：${info.user}@${body.host} (${info.os}/${info.arch}, systemd=${info.hasSystemd ? '可用' : '不可用'})`, 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#deploy-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = { ...readDeployForm(), async: true };
    const logEl = $('#deploy-log');
    const badge = $('#deploy-job-badge');
    const submitBtn = $('#btn-deploy-submit');
    $('#deploy-result-card').classList.add('hidden');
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
          toast('部署失败: ' + (d.error || ''), 'err');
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
    $('#deploy-result-body').innerHTML = `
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
      state.nodes.map((n) => `<option value="${esc(n.id)}">${esc(n.name)} (${esc(n.host)}:${n.bindPort})</option>`).join('');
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
