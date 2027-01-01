window.__ModuleLoader__.load({
  id: 'dsh-frpdeck',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useRef, useCallback } = React;

    const PKG_NAME = 'dsh-frpdeck';
    const BASE = '/api/frpdeck';
    const API = `${BASE}/api/v1`;

    // ---------- Shared lightweight store for badge / header / console ----------
    const storeListeners = new Set();
    const shared = {
      meta: null,
      nodes: [],
      clients: [],
      backups: [],
      portNotes: {},
      rescue: null,
      settings: { frpVersion: '', mirror: '' },
      loading: false,
      togglingTools: false,
      error: '',
      refreshSeq: 0,
    };

    function emitStore() {
      for (const fn of storeListeners) {
        try { fn(); } catch {}
      }
    }

    function useSharedStore() {
      const [, setTick] = useState(0);
      useEffect(() => {
        const cb = () => setTick(t => t + 1);
        storeListeners.add(cb);
        return () => { storeListeners.delete(cb); };
      }, []);
      return shared;
    }

    async function apiFetch(path, opts = {}) {
      const headers = { ...(opts.headers || {}) };
      let body = opts.body;
      if (body !== undefined && typeof body !== 'string') {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(body);
      }
      const res = await fetch(path, { credentials: 'same-origin', ...opts, headers, body });
      const json = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok || json.ok === false) {
        const err = new Error(json.error || `请求失败 (${res.status})`);
        err.code = json.code;
        err.details = json.details;
        throw err;
      }
      return json.data;
    }

    async function refreshAll() {
      shared.loading = true;
      shared.error = '';
      emitStore();
      try {
        const [meta, portNotes, rescue] = await Promise.all([
          apiFetch(`${BASE}/meta`),
          apiFetch(`${BASE}/port-notes`).catch(() => ({})),
          apiFetch(`${BASE}/rescue/status`).catch(() => null),
        ]);
        shared.meta = meta;
        shared.portNotes = (portNotes && typeof portNotes === 'object') ? portNotes : {};
        shared.rescue = rescue;
        if (meta && meta.ready) {
          const [nodes, clients, backups, settings] = await Promise.all([
            apiFetch(`${API}/nodes`),
            apiFetch(`${API}/clients`),
            apiFetch(`${API}/backups`),
            apiFetch(`${API}/settings`),
          ]);
          shared.nodes = Array.isArray(nodes) ? nodes : [];
          shared.clients = Array.isArray(clients) ? clients : [];
          shared.backups = Array.isArray(backups) ? backups : [];
          shared.settings = settings || { frpVersion: '', mirror: '' };
        }
      } catch (err) {
        shared.error = String(err?.message || err);
      } finally {
        shared.loading = false;
        shared.refreshSeq += 1;
        emitStore();
      }
    }

    async function setAgentToolsEnabled(enabled, notify) {
      shared.togglingTools = true;
      emitStore();
      try {
        const nextMeta = await apiFetch(`${BASE}/plugin-config`, {
          method: 'PUT',
          body: { exposeAgentTools: Boolean(enabled) },
        });
        shared.meta = nextMeta;
        emitStore();
        if (notify) {
          notify(
            enabled
              ? `已向 Agent 开放 ${nextMeta?.agentTools?.registeredCount || 2} 个 FRPDeck 工具（立即生效）`
              : '已关闭对 Agent 的工具开放（当前 0 占用，立即生效）',
            'ok',
          );
        }
      } catch (err) {
        if (notify) notify(`切换失败: ${err.message}`, 'err');
      } finally {
        shared.togglingTools = false;
        emitStore();
      }
    }

    async function savePortNote(scope, key, note) {
      const nextNotes = await apiFetch(`${BASE}/port-notes`, {
        method: 'PUT',
        body: { scope, key, note },
      });
      shared.portNotes = (nextNotes && typeof nextNotes === 'object') ? nextNotes : {};
      emitStore();
      return shared.portNotes;
    }

    async function refreshRescue() {
      try {
        shared.rescue = await apiFetch(`${BASE}/rescue/status`);
        emitStore();
        return shared.rescue;
      } catch {
        return shared.rescue;
      }
    }

    // ---------- Crisp minimal SVG Icons ----------
    const ICON_PATHS = {
      server: 'M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6Zm0 9a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3Zm4-7.5h.01M8 16.5h.01',
      rocket: 'M5 19c1.5-1.5 2-3.5 2-3.5s2 .5 3.5-1L19 6a1.5 1.5 0 0 0-2-2L8.5 12.5c-1.5 1.5-1 3.5-1 3.5s-2 .5-2.5 3Zm7-13 4 4M9 11l-4 1-1 3 3-1m6 1 1 4-3 1 1-4',
      tunnel: 'M4 12h4l2-5 4 10 2-5h4',
      sliders: 'M4 7h10M18 7h2M14 5v4M4 17h4M12 17h8M8 15v4M4 12h14M18 10v4',
      bot: 'M12 3v3M5 10a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v5a4 4 0 0 1-4 4H9a4 4 0 0 1-4-4v-5Zm4.5 2.5h.01M14.5 12.5h.01M9.5 16h5',
      refresh: 'M20 11a8 8 0 1 0 1.5 4.7M20 4v7h-7',
      shield: 'M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Zm-2.5 9.2 1.8 1.8 3.7-4',
      key: 'M15 7a4 4 0 1 0-3.87 5L5 18.1V20h2.5v-2H10v-2.5l1.9-1.9A4 4 0 0 0 15 7Zm1 0h.01',
      terminal: 'M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6Zm4 4 3 2.5L8 15m5 0h3',
      copy: 'M9 9h10a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Zm-4 6H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1',
      plus: 'M12 5v14M5 12h14',
      trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2',
      upload: 'M12 16V4m0 0-4 4m4-4 4 4M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2',
      download: 'M12 4v12m0 0-4-4m4 4 4-4M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2',
      play: 'M7 5v14l12-7-12-7Z',
      stop: 'M6 6h12v12H6z',
      activity: 'M3 12h4l3-7 4 14 3-7h4',
      check: 'M5 13l4 4L19 7',
      power: 'M12 3v8M6.4 6.4a8 8 0 1 0 11.2 0',
      close: 'M6 6l12 12M18 6 6 18',
    };

    function Icon({ name, size = 14, className = '' }) {
      const d = ICON_PATHS[name] || '';
      return h('svg', {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.85,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
        className: `fd-icon${className ? ` ${className}` : ''}`,
      }, h('path', { d }));
    }

    function ToggleSwitch({ checked, disabled, onChange, label }) {
      return h('button', {
        type: 'button',
        role: 'switch',
        'aria-checked': Boolean(checked),
        'aria-label': label || '切换开关',
        disabled: Boolean(disabled),
        className: `fd-switch${checked ? ' is-on' : ''}`,
        onClick: e => {
          e.stopPropagation();
          if (!disabled) onChange(!checked);
        },
      }, h('span', { className: 'fd-switch-thumb' }));
    }

    function TerminalBox({ title, text, tall, onCopy }) {
      return h('div', { className: 'fd-term' },
        h('div', { className: 'fd-term-bar' },
          h('div', { className: 'fd-row', style: { gap: '6px' } },
            h('span', { className: 'fd-term-dots' },
              h('i', { className: 'is-r' }),
              h('i', { className: 'is-y' }),
              h('i', { className: 'is-g' })),
            h('span', { className: 'fd-term-title' }, title || 'Console Output')),
          onCopy ? h('button', {
            type: 'button',
            className: 'fd-term-copy',
            onClick: () => onCopy(text || ''),
          }, h(Icon, { name: 'copy', size: 12 }), '复制') : null),
        h('pre', { className: `fd-term-body${tall ? ' is-tall' : ''}` }, text));
    }

    function formatBytes(n) {
      let v = Number(n || 0);
      if (v < 1024) return `${v} B`;
      const units = ['KB', 'MB', 'GB', 'TB'];
      let i = -1;
      do { v /= 1024; i += 1; } while (v >= 1024 && i < units.length - 1);
      return `${v.toFixed(1)} ${units[i]}`;
    }

    function formatTime(v) {
      if (!v) return '-';
      try { return new Date(v).toLocaleString(); } catch { return String(v); }
    }

    function nodeRoleBadge(n) {
      if (n.hubEnabled) {
        if (!n.hubLoggedIn) return { cls: 'fd-badge-warn', text: 'Hub · 待登录', dot: 'warn' };
        return n.hubRole === 'admin'
          ? { cls: 'fd-badge-ok', text: `管理员 · ${n.hubUsername}`, dot: 'ok' }
          : { cls: 'fd-badge-info', text: `普通用户 · ${n.hubUsername}`, dot: 'info' };
      }
      if (n.local) return { cls: 'fd-badge-info', text: '本机 + API', dot: 'info' };
      return { cls: 'fd-badge-subtle', text: n.hasSsh ? 'SSH + API' : 'Dashboard', dot: 'subtle' };
    }

    function protoBadgeClass(type) {
      const t = String(type || '').toLowerCase();
      if (t === 'http' || t === 'https') return 'fd-badge-ok';
      if (t === 'stcp' || t === 'xtcp' || t === 'sudp') return 'fd-badge-purple';
      return 'fd-badge-info';
    }

    function parseAllowPorts(raw) {
      const str = String(raw || '').trim();
      if (!str) {
        return { raw: '', unrestricted: true, items: [], totalPorts: 0 };
      }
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

    function inferFrpTunnelPurpose(proxy, clientHost = '') {
      if (!proxy) return '';
      const name = String(proxy.name || '').toLowerCase();
      const type = String(proxy.type || '').toLowerCase();
      const lp = Number(proxy.conf?.localPort || 0);
      const rp = Number(proxy.conf?.remotePort || 0);

      let service = '';
      if (name.includes('orca') || lp === 6768) service = 'Orca 远程 Runtime 接入';
      else if (name.includes('ssh') || lp === 22) service = 'SSH 远程登录';
      else if (name.includes('rustdesk') || lp === 21118 || lp === 21116) service = 'RustDesk 远程直连';
      else if (name.includes('rdp') || lp === 3389) service = 'Windows RDP 远程桌面';
      else if (name.includes('pg') || name.includes('postgres') || lp === 5432) service = 'PostgreSQL 数据库';
      else if (name.includes('minio') || name.includes('s3') || lp === 9000 || lp === 19000 || lp === 19001) service = 'MinIO 对象存储';
      else if (name.includes('mysql') || lp === 3306) service = 'MySQL 数据库';
      else if (name.includes('redis') || lp === 6379) service = 'Redis 缓存服务';
      else if (type === 'http' || type === 'https' || name.includes('web') || name.includes('http') || lp === 80 || lp === 443) service = 'Web / HTTP 服务';
      else service = `${String(type || 'tcp').toUpperCase()} 穿透隧道`;

      const isSecret = type === 'stcp' || type === 'xtcp' || type === 'sudp';
      const detail = [];
      if (lp > 0) detail.push(`→ :${lp}`);
      if (isSecret) detail.push('隐身通道，不占公网端口');
      else if (rp > 0 && !lp) detail.push(`公网 :${rp}`);

      const prefix = clientHost ? `${clientHost} · ` : '';
      return `${prefix}${service}${detail.length ? `（${detail.join('，')}）` : ''}`;
    }

    function buildFrpInfraPorts(node, info, meta, nodeNotes = {}) {
      const rows = [];
      const add = (key, scopeLabel, scopeBadge, proto, addr, copyPort, defaultPurpose, stateText = '运行中', stateOk = true) => {
        const customNote = String(nodeNotes[key] || '').trim();
        rows.push({
          key,
          scopeLabel,
          scopeBadge,
          proto,
          addr,
          copyPort: String(copyPort || ''),
          defaultPurpose,
          customNote,
          purpose: customNote || defaultPurpose,
          isCustom: Boolean(customNote),
          stateText,
          stateOk,
        });
      };

      const bindPort = Number(info?.bindPort || node.bindPort || 7000);
      add(
        'infra:bind',
        '远端公网',
        'fd-badge-warn',
        'TCP',
        `${node.host}:${bindPort}`,
        bindPort,
        'FRP 核心接入与数据口（供各内网机 frpc 登录、承载 TCP/UDP/STCP 隧道）',
        '监听中',
        true,
      );

      if (node.hubEnabled) {
        const hubPort = Number(node.hubPort || 7500);
        add(
          'infra:hub',
          '远端公网',
          'fd-badge-info',
          'HTTPS',
          `${node.host}:${hubPort}`,
          hubPort,
          'FRPDeck 远程 Hub 控制面（多账号管理、在线编辑 frps.toml 与实时监控）',
          node.hubLoggedIn ? '已登录' : '待登录',
          Boolean(node.hubLoggedIn),
        );
      } else if (Number(node.dashboardPort || 0) > 0) {
        add(
          'infra:dashboard',
          '远端服务端',
          'fd-badge-info',
          'HTTP',
          `${node.host}:${node.dashboardPort}`,
          node.dashboardPort,
          'frps 原生 Dashboard 管理与状态监控面板',
          '监听中',
          true,
        );
      }

      if (Number(info?.vhostHTTPPort || 0) > 0) {
        add('infra:vhost-http', '远端公网', 'fd-badge-ok', 'HTTP', `${node.host}:${info.vhostHTTPPort}`, info.vhostHTTPPort, 'HTTP 虚拟主机域名转发入口');
      }
      if (Number(info?.vhostHTTPSPort || 0) > 0) {
        add('infra:vhost-https', '远端公网', 'fd-badge-ok', 'HTTPS', `${node.host}:${info.vhostHTTPSPort}`, info.vhostHTTPSPort, 'HTTPS 虚拟主机域名转发入口');
      }
      if (Number(info?.kcpBindPort || 0) > 0) {
        add('infra:kcp', '远端公网', 'fd-badge-purple', 'UDP/KCP', `${node.host}:${info.kcpBindPort}`, info.kcpBindPort, 'KCP 弱网加速传输监听口');
      }
      if (Number(info?.quicBindPort || 0) > 0) {
        add('infra:quic', '远端公网', 'fd-badge-purple', 'UDP/QUIC', `${node.host}:${info.quicBindPort}`, info.quicBindPort, 'QUIC 加速传输监听口');
      }

      let localAddr = '127.0.0.1:17500';
      let localPort = '17500';
      try {
        const u = new URL(meta?.targetUrl || 'http://127.0.0.1:17500');
        localPort = u.port || (u.protocol === 'https:' ? '443' : '80');
        localAddr = `${u.hostname}:${localPort}`;
      } catch {}
      add(
        'infra:local-ctrl',
        '本机回环',
        'fd-badge-subtle',
        'HTTP',
        localAddr,
        localPort,
        '本机 FRPDeck Web/API 控制面（仅限本机访问，供 DSH 插件与 CLI 调用）',
        meta?.ready ? '运行中' : '未就绪',
        Boolean(meta?.ready),
      );

      return rows;
    }

    function buildPortRows(parsed, usedMap, proxies = [], clients = [], nodeNotes = {}) {
      const clientHostById = new Map();
      for (const c of (clients || [])) {
        const cid = String(c.clientID || c.key || '');
        if (cid && c.hostname) clientHostById.set(cid, String(c.hostname));
      }
      const proxyByPort = new Map();
      const secretProxies = [];
      for (const p of (proxies || [])) {
        const rp = Number(p?.conf?.remotePort || 0);
        if (rp > 0) {
          const pk = String(rp);
          const prev = proxyByPort.get(pk);
          if (!prev || (prev.status !== 'online' && p.status === 'online')) {
            proxyByPort.set(pk, p);
          }
        } else {
          const t = String(p.type || '').toLowerCase();
          if (t === 'stcp' || t === 'xtcp' || t === 'sudp' || t === 'http' || t === 'https') {
            secretProxies.push(p);
          }
        }
      }

      const usedEntries = Object.entries(usedMap || {})
        .map(([p, name]) => ({ port: Number(p), portStr: String(p), name: String(name || '') }))
        .sort((a, b) => a.port - b.port);
      const rows = [];
      const covered = new Set();

      const makePortRow = ({ key, port, portStr, usedBy, extra = false }) => {
        const proxy = proxyByPort.get(portStr) || null;
        const clientHost = proxy ? (clientHostById.get(String(proxy.clientID || '')) || '') : '';
        const customNote = String(nodeNotes[portStr] || '').trim();
        const autoPurpose = proxy
          ? inferFrpTunnelPurpose(proxy, clientHost)
          : (usedBy ? `由隧道 ${usedBy} 占用` : '空闲可分配（未被占用）');
        const purpose = customNote || autoPurpose;
        return {
          key,
          kind: 'port',
          noteKey: portStr,
          port,
          label: `:${portStr}`,
          copyPort: portStr,
          status: usedBy ? 'used' : 'free',
          usedBy,
          proxy,
          clientHost,
          customNote,
          autoPurpose,
          purpose,
          isCustom: Boolean(customNote),
          extra,
          count: 1,
          searchText: `${portStr} ${usedBy} ${clientHost} ${purpose}`.toLowerCase(),
        };
      };

      const appendSecretRows = () => {
        for (const p of secretProxies) {
          const t = String(p.type || 'stcp').toLowerCase();
          const noteKey = `${t}:${p.name}`;
          const clientHost = clientHostById.get(String(p.clientID || '')) || '';
          const customNote = String(nodeNotes[noteKey] || '').trim();
          const autoPurpose = inferFrpTunnelPurpose(p, clientHost);
          const purpose = customNote || autoPurpose;
          const domainLabel = ((p.conf?.customDomains || []).join(', ') || p.conf?.subdomain || '');
          rows.push({
            key: `sec:${noteKey}`,
            kind: 'secret',
            noteKey,
            label: domainLabel || '隐身（无公网口）',
            proto: t.toUpperCase(),
            copyPort: p.name,
            status: 'secret',
            online: p.status === 'online',
            usedBy: p.name,
            proxy: p,
            clientHost,
            customNote,
            autoPurpose,
            purpose,
            isCustom: Boolean(customNote),
            count: 1,
            searchText: `${t} ${p.name} ${domainLabel} ${clientHost} ${purpose} stcp 隐身`.toLowerCase(),
          });
        }
      };

      if (parsed.unrestricted) {
        for (const u of usedEntries) {
          rows.push(makePortRow({ key: `u:${u.portStr}`, port: u.port, portStr: u.portStr, usedBy: u.name }));
        }
        appendSecretRows();
        return rows;
      }

      const canExpandAll = parsed.totalPorts <= 256;
      const seenPorts = new Set();

      for (const item of parsed.items) {
        if (Number.isNaN(item.start)) {
          const customNote = String(nodeNotes[item.raw] || '').trim();
          rows.push({
            key: `raw:${item.raw}`,
            kind: 'raw',
            noteKey: item.raw,
            label: item.raw,
            copyPort: item.raw,
            status: 'free',
            usedBy: '',
            customNote,
            autoPurpose: '自定义端口规则',
            purpose: customNote || '自定义端口规则',
            isCustom: Boolean(customNote),
            count: 1,
            searchText: `${item.raw} ${customNote}`.toLowerCase(),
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
            rows.push(makePortRow({ key: `p:${ps}`, port: p, portStr: ps, usedBy }));
          }
        } else {
          const inRangeUsed = usedEntries.filter(u => u.port >= item.start && u.port <= item.end);
          for (const u of inRangeUsed) covered.add(u.portStr);
          const rangeKey = `${item.start}-${item.end}`;
          const customNote = String(nodeNotes[rangeKey] || '').trim();
          const autoPurpose = inRangeUsed.length
            ? `端口池（已分配 ${inRangeUsed.length} 个映射）`
            : `空闲端口池（共 ${item.count.toLocaleString()} 个端口）`;
          const purpose = customNote || autoPurpose;
          rows.push({
            key: `r:${rangeKey}`,
            kind: 'range',
            noteKey: rangeKey,
            start: item.start,
            end: item.end,
            label: `${item.start} – ${item.end}`,
            copyPort: rangeKey,
            status: inRangeUsed.length ? 'used' : 'free',
            usedEntries: inRangeUsed,
            usedBy: inRangeUsed.map(u => `${u.portStr}(${u.name})`).join(', '),
            customNote,
            autoPurpose,
            purpose,
            isCustom: Boolean(customNote),
            count: item.count,
            searchText: `${rangeKey} ${inRangeUsed.map(u => `${u.portStr} ${u.name}`).join(' ')} ${purpose}`.toLowerCase(),
          });
        }
      }

      for (const u of usedEntries) {
        if (covered.has(u.portStr)) continue;
        rows.push(makePortRow({ key: `extra:${u.portStr}`, port: u.port, portStr: u.portStr, usedBy: u.name, extra: true }));
      }
      appendSecretRows();
      return rows;
    }

    function AllowPortsPreview({ raw, maxChips = 2 }) {
      const parsed = parseAllowPorts(raw);
      if (parsed.unrestricted) {
        return h('span', { className: 'fd-mono fd-xs fd-strong' }, '不限制');
      }
      const shown = parsed.items.slice(0, maxChips);
      const rest = parsed.items.length - shown.length;
      return h('div', { className: 'fd-port-chips', title: parsed.raw },
        shown.map(it => h('span', { key: it.raw, className: 'fd-port-chip fd-mono' }, it.raw)),
        rest > 0 ? h('span', { className: 'fd-port-chip is-more fd-mono' }, `+${rest}`) : null);
    }

    async function copyText(text, notify) {
      try {
        await navigator.clipboard.writeText(text);
        notify('已复制到剪贴板', 'ok');
      } catch {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
        notify('已复制到剪贴板', 'ok');
      }
    }

    function streamJob(jobId, onLog, onDone) {
      let finished = false;
      const done = payload => {
        if (finished) return;
        finished = true;
        onDone(payload);
      };
      const poll = async () => {
        while (!finished) {
          await new Promise(r => setTimeout(r, 1000));
          if (finished) return;
          try {
            const job = await apiFetch(`${API}/deploy/jobs/${encodeURIComponent(jobId)}`);
            if (Array.isArray(job.logs)) onLog(job.logs.join('\n') + (job.logs.length ? '\n' : ''), true);
            if (job.status !== 'running') { done(job); return; }
          } catch (err) {
            done({ status: 'failed', error: String(err?.message || err) });
            return;
          }
        }
      };
      const es = new EventSource(`${API}/deploy/jobs/${encodeURIComponent(jobId)}/stream`);
      es.addEventListener('log', ev => {
        try {
          const d = JSON.parse(ev.data);
          onLog(`${d.line}\n`, false);
        } catch {}
      });
      es.addEventListener('done', ev => {
        es.close();
        try { done(JSON.parse(ev.data)); } catch { done({ status: 'failed', error: '任务结果解析失败' }); }
      });
      es.onerror = () => {
        es.close();
        if (!finished) poll();
      };
      return () => {
        finished = true;
        try { es.close(); } catch {}
      };
    }

    // ---------- Reusable SSH Key Field (.pem / OpenSSH / PKCS#8) ----------
    function SshKeyField({ value, passphrase, onChangeKey, onChangePass, label = 'SSH 私钥（可选）', rows = 2 }) {
      const [info, setInfo] = useState(null);
      const [fromFile, setFromFile] = useState(false);
      const seqRef = useRef(0);

      useEffect(() => {
        const trimmed = (value || '').trim();
        if (!trimmed) { setInfo(null); return; }
        if (!fromFile && !trimmed.includes('-----BEGIN') && (trimmed.includes('\n') || trimmed.length < 40)) {
          setInfo(null);
          return;
        }
        const mine = ++seqRef.current;
        const t = setTimeout(async () => {
          try {
            const data = await apiFetch(`${API}/ssh/key-info`, {
              method: 'POST',
              body: { key: trimmed, passphrase: passphrase || '' },
            });
            if (mine === seqRef.current) setInfo({ ok: true, data });
          } catch (err) {
            if (mine === seqRef.current) {
              setInfo({ ok: false, code: err.code, error: err.message, data: err.details?.info || {} });
            }
          }
        }, 300);
        return () => clearTimeout(t);
      }, [value, passphrase, fromFile]);

      const needPass = info && (
        (info.ok && info.data?.encrypted) ||
        info.code === 'key_passphrase_required' ||
        info.code === 'key_passphrase_wrong'
      );

      async function onPickFile(ev) {
        const f = ev.target.files && ev.target.files[0];
        ev.target.value = '';
        if (!f) return;
        if (f.size > 256 * 1024) return;
        const txt = (await f.text()).trim();
        setFromFile(true);
        onChangeKey(txt);
      }

      return h('div', { className: 'fd-field', style: { marginTop: '10px' } },
        h('div', { className: 'fd-row fd-between' },
          h('span', { className: 'fd-label' }, label),
          h('label', { className: 'fd-btn fd-btn-xs' },
            h(Icon, { name: 'upload', size: 12 }),
            '选择 .pem 文件',
            h('input', { type: 'file', accept: '.pem,.key,id_rsa,id_ed25519', className: 'fd-hidden', onChange: onPickFile }))),
        h('textarea', {
          className: 'fd-textarea fd-mono',
          rows,
          spellCheck: false,
          placeholder: '-----BEGIN RSA PRIVATE KEY-----\n选择文件或粘贴私钥（留空则尝试密码或本机 ssh-agent）',
          value: value || '',
          onChange: e => { setFromFile(false); onChangeKey(e.target.value); },
        }),
        needPass ? h('input', {
          className: 'fd-input',
          type: 'password',
          autoComplete: 'new-password',
          placeholder: '私钥口令 (passphrase)',
          value: passphrase || '',
          onChange: e => onChangePass(e.target.value),
        }) : null,
        info ? h('div', {
          className: `fd-key-preview ${info.ok ? 'is-ok' : (info.code === 'key_passphrase_required' ? 'is-warn' : 'is-err')}`,
        }, info.ok
          ? `✓ ${info.data.label || '私钥'} · ${info.data.formatLabel || ''} · ${info.data.encrypted ? '已加密' : '未加密'}${info.data.fingerprint ? ` · ${info.data.fingerprint}` : ''}`
          : (info.code === 'key_passphrase_required' ? '⚠ 私钥已加密，请输入上方私钥口令' : `✗ ${info.error}`)) : null);
    }

    // ---------- Modal Shell ----------
    function Modal({ title, subtitle, wide, onClose, children }) {
      useEffect(() => {
        const onKey = e => { if (e.key === 'Escape') onClose(); };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
      }, [onClose]);
      return h('div', { className: 'fd-modal-mask', onClick: e => { if (e.target === e.currentTarget) onClose(); } },
        h('div', { className: `fd-modal${wide ? ' is-wide' : ''}` },
          h('div', { className: 'fd-modal-head' },
            h('div', null,
              h('h3', null, title),
              subtitle ? h('div', { className: 'fd-muted fd-xs', style: { marginTop: '2px' } }, subtitle) : null),
            h('button', { type: 'button', className: 'fd-icon-btn', 'aria-label': '关闭', onClick: onClose }, h(Icon, { name: 'close', size: 15 }))),
          h('div', { className: 'fd-modal-body' }, children)));
    }

    // ---------- Node Detail Panel ----------
    function NodeDetailPanel({ node, meta, portNotes, onClose, onRefreshNodes, onOpenHubLogin, onOpenSSHReg, onOpenSSHUninstall, onOpenCreateClient, notify }) {
      const [tab, setTab] = useState('proxies');
      const [ov, setOv] = useState(null);
      const [loading, setLoading] = useState(false);
      const [opsOut, setOpsOut] = useState('点击上方按钮执行状态检查、启停重启或拉取日志...');
      const [cfgText, setCfgText] = useState('');
      const [cfgLoaded, setCfgLoaded] = useState(false);
      const [users, setUsers] = useState([]);
      const [usersLoading, setUsersLoading] = useState(false);
      const [oldPass, setOldPass] = useState('');
      const [newPass, setNewPass] = useState('');
      const [portQuery, setPortQuery] = useState('');
      const [portFilter, setPortFilter] = useState('all');
      const [noteModal, setNoteModal] = useState(null);
      const [noteSaving, setNoteSaving] = useState(false);
      const [busy, setBusy] = useState('');
      const reqSeqRef = useRef({ ov: 0, cfg: 0, users: 0 });

      const isHub = Boolean(node.hubEnabled);
      const isLoggedIn = isHub && Boolean(node.hubLoggedIn);
      const isAdmin = !isHub || (isLoggedIn && node.hubRole === 'admin');

      const loadOverview = useCallback(async () => {
        const seq = ++reqSeqRef.current.ov;
        setLoading(true);
        try {
          const data = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/overview`);
          if (seq === reqSeqRef.current.ov) {
            setOv(data);
            const liveAllow = data?.serverInfo?.allowPortsStr;
            if (typeof liveAllow === 'string') {
              const target = shared.nodes.find(x => x.id === node.id);
              if (target && target.allowPorts !== liveAllow) {
                target.allowPorts = liveAllow;
                emitStore();
              }
            }
          }
        } catch (err) {
          if (seq === reqSeqRef.current.ov) notify(err.message, 'err');
        } finally {
          if (seq === reqSeqRef.current.ov) setLoading(false);
        }
      }, [node.id, notify]);

      const loadConfig = useCallback(async () => {
        const seq = ++reqSeqRef.current.cfg;
        setCfgLoaded(false);
        setCfgText('读取中...');
        try {
          const res = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/config`);
          if (seq === reqSeqRef.current.cfg) {
            setCfgText(res.content || '');
            setCfgLoaded(true);
          }
        } catch (err) {
          if (seq === reqSeqRef.current.cfg) {
            setCfgText('');
            notify(err.message, 'err');
          }
        }
      }, [node.id, notify]);

      const loadUsers = useCallback(async () => {
        const seq = ++reqSeqRef.current.users;
        setUsersLoading(true);
        try {
          const list = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/users`);
          if (seq === reqSeqRef.current.users) setUsers(Array.isArray(list) ? list : []);
        } catch (err) {
          if (seq === reqSeqRef.current.users) notify(err.message, 'err');
        } finally {
          if (seq === reqSeqRef.current.users) setUsersLoading(false);
        }
      }, [node.id, notify]);

      useEffect(() => {
        setTab('proxies');
        setOv(null);
        setCfgLoaded(false);
        setCfgText('');
        setUsers([]);
        setPortQuery('');
        setPortFilter('all');
        loadOverview();
      }, [node.id, loadOverview]);

      useEffect(() => {
        if (tab === 'config' && isAdmin) loadConfig();
        if (tab === 'users' && isLoggedIn && node.hubRole === 'admin') loadUsers();
      }, [tab, isAdmin, isLoggedIn, node.hubRole, loadConfig, loadUsers]);

      async function svcAction(action) {
        setBusy(action);
        setOpsOut(`正在执行 ${action} ...`);
        try {
          const res = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/service/${action}`, { method: 'POST' });
          setOpsOut(res.output || '(执行完成)');
          notify(`执行 ${action} 成功`, 'ok');
          if (action !== 'status') loadOverview();
        } catch (err) {
          setOpsOut(`错误: ${err.message}`);
          notify(err.message, 'err');
        } finally {
          setBusy('');
        }
      }

      async function fetchLogs() {
        setBusy('logs');
        setOpsOut('正在拉取日志...');
        try {
          const res = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/logs?lines=120`);
          setOpsOut(res.logs || '(日志为空)');
        } catch (err) {
          setOpsOut(`错误: ${err.message}`);
          notify(err.message, 'err');
        } finally {
          setBusy('');
        }
      }

      async function saveConfig() {
        if (!cfgLoaded) return;
        setBusy('saveCfg');
        try {
          await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/config`, {
            method: 'PUT',
            body: { content: cfgText, restart: true },
          });
          notify('frps.toml 校验通过并已重启生效', 'ok');
          await onRefreshNodes();
          loadOverview();
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusy('');
        }
      }

      async function updateUser(uid, body, okMsg) {
        try {
          await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/users/${encodeURIComponent(uid)}`, {
            method: 'PUT',
            body,
          });
          notify(okMsg, 'ok');
          loadUsers();
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      async function deleteUser(u) {
        if (!window.confirm(`确定删除账号「${u.username}」？该账号将立即失效。`)) return;
        try {
          await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/users/${encodeURIComponent(u.id)}`, { method: 'DELETE' });
          notify('账号已删除', 'ok');
          loadUsers();
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      async function handleProbe() {
        try {
          const res = await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/probe`);
          notify(
            `BindPort(${res.bindPort.port}): ${res.bindPort.reachable ? `可达 ${res.bindPort.latencyMs}ms` : '不可达'} · 管理口(${res.dashboardPort.port}): ${res.dashboardPort.reachable ? `可达 ${res.dashboardPort.latencyMs}ms` : '不可达'}`,
            res.bindPort.reachable ? 'ok' : 'err',
          );
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      const info = ov?.serverInfo || {};
      const proxies = ov?.proxies || [];
      const clients = ov?.clients || [];
      const clientHostById = new Map();
      for (const c of clients) {
        const cid = String(c.clientID || c.key || '');
        if (cid && c.hostname) clientHostById.set(cid, String(c.hostname));
      }
      const nodeNotes = (portNotes && portNotes[node.id]) || {};
      const infraPorts = buildFrpInfraPorts(node, info, meta, nodeNotes);
      const usedPortsMap = ov?.usedPorts || {};
      const usedPorts = Object.keys(usedPortsMap).sort((a, b) => Number(a) - Number(b));
      const allowPortsRaw = info.allowPortsStr || node.allowPorts || '';
      const parsedPorts = parseAllowPorts(allowPortsRaw);
      const portRows = buildPortRows(parsedPorts, usedPortsMap, proxies, clients, nodeNotes);
      const secretRowCount = portRows.filter(r => r.kind === 'secret').length;
      const usedInAllowed = parsedPorts.unrestricted
        ? usedPorts.length
        : portRows.reduce((acc, r) => acc + (r.extra || r.kind === 'secret' ? 0 : (r.kind === 'range' ? r.usedEntries.length : (r.status === 'used' ? 1 : 0))), 0);
      const freePortCount = parsedPorts.unrestricted ? null : Math.max(0, parsedPorts.totalPorts - usedInAllowed);
      const normalizedPortQuery = portQuery.trim().toLowerCase();
      const filteredPortRows = portRows.filter(row => {
        if (portFilter === 'used' && row.status !== 'used') return false;
        if (portFilter === 'free' && row.status !== 'free') return false;
        if (portFilter === 'secret' && row.kind !== 'secret') return false;
        if (normalizedPortQuery && !row.searchText.includes(normalizedPortQuery)) return false;
        return true;
      });

      function openPortNoteEditor({ key, title, autoPurpose, currentNote }) {
        setNoteModal({
          scope: node.id,
          key,
          title,
          autoPurpose: autoPurpose || '',
          value: currentNote || '',
        });
      }

      async function handleSavePortNote(e, forceClear = false) {
        if (e) e.preventDefault();
        if (!noteModal) return;
        setNoteSaving(true);
        try {
          const val = forceClear ? '' : String(noteModal.value || '').trim();
          await savePortNote(noteModal.scope, noteModal.key, val);
          notify(val ? '端口用途备注已保存' : '已清除自定义备注，恢复自动识别', 'ok');
          setNoteModal(null);
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setNoteSaving(false);
        }
      }

      return h('div', { className: 'fd-card fd-detail-panel' },
        h('div', { className: 'fd-detail-banner' },
          h('div', { className: 'fd-card-head', style: { marginBottom: 0 } },
            h('div', null,
              h('div', { className: 'fd-row' },
                h('span', { className: `fd-dot ${ov?.online ? 'is-ok is-pulse' : (isHub && !isLoggedIn ? 'is-warn' : 'is-err')}` }),
                h('strong', { style: { fontSize: '15px' } }, node.name),
                ov
                  ? (ov.online
                    ? h('span', { className: 'fd-badge fd-badge-ok' }, `在线 · v${info.version || node.frpVersion || ''}`)
                    : h('span', { className: `fd-badge ${isHub && !isLoggedIn ? 'fd-badge-warn' : 'fd-badge-err'}` }, isHub && !isLoggedIn ? '待登录' : '不可达'))
                  : h('span', { className: 'fd-badge fd-badge-subtle' }, loading ? '连接中…' : '-')),
              h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '4px' } },
                `${node.host}:${node.bindPort}${isHub ? `  ·  Hub ${node.hubUrl || ''}  ·  账号 ${isLoggedIn ? `${node.hubUsername} (${node.hubRole})` : '未登录'}` : `  ·  Dashboard :${node.dashboardPort}`}`)),
            h('div', { className: 'fd-actions' },
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: loadOverview }, h(Icon, { name: 'refresh', size: 12 }), '刷新'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: handleProbe }, h(Icon, { name: 'activity', size: 12 }), '拨测'),
              isLoggedIn ? h('button', {
                type: 'button',
                className: 'fd-btn fd-btn-xs',
                onClick: async () => {
                  try {
                    await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/sync`, { method: 'POST' });
                    notify('已同步最新角色与 FRPC 凭证', 'ok');
                    await onRefreshNodes();
                    loadOverview();
                  } catch (err) { notify(err.message, 'err'); }
                },
              }, '同步凭据') : null,
              isHub ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenHubLogin(node) }, isLoggedIn ? '切换账号' : '账密登录') : null,
              isHub ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenSSHReg(node) }, 'SSH 注册') : null,
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onOpenCreateClient(node.id) }, h(Icon, { name: 'plus', size: 12 }), '创建穿透'),
              !node.local ? h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', onClick: () => onOpenSSHUninstall(node) }, 'SSH 卸载') : null,
              h('button', { type: 'button', className: 'fd-icon-btn', 'aria-label': '收起', onClick: onClose }, h(Icon, { name: 'close', size: 14 }))))),

        ov && !ov.online ? h('div', { className: `fd-alert ${isHub && !isLoggedIn ? 'fd-alert-warn' : 'fd-alert-err'}` },
          isHub && !isLoggedIn
            ? '此远程服务端尚未登录账号：点击右上角「SSH 注册」或「账密登录」接入管理。'
            : (ov.error || '无法连接服务端接口，请检查安全组端口或服务运行状态。')) : null,

        h('div', { className: 'fd-stats' },
          [
            ['客户端连接', info.clientCounts ?? '-'],
            ['活跃连接', info.curConns ?? '-'],
            ['在线隧道', proxies.length],
            ['入站流量', ov?.online ? formatBytes(info.totalTrafficIn) : '-'],
            ['出站流量', ov?.online ? formatBytes(info.totalTrafficOut) : '-'],
          ].map(([k, v]) => h('div', { key: k, className: 'fd-stat' },
            h('div', { className: 'fd-muted fd-xs' }, k),
            h('div', { className: 'fd-stat-val fd-mono' }, String(v)))),
          h('button', {
            type: 'button',
            className: `fd-stat fd-stat-btn${tab === 'ports' ? ' is-active' : ''}`,
            title: allowPortsRaw || '不限制',
            onClick: () => setTab('ports'),
          },
          h('div', { className: 'fd-row fd-between', style: { gap: '4px' } },
            h('span', { className: 'fd-muted fd-xs' }, '允许端口'),
            h('span', { className: 'fd-stat-link' }, '列表 ›')),
          h('div', { className: 'fd-stat-val fd-mono' },
            parsedPorts.unrestricted ? '不限制' : `${parsedPorts.totalPorts.toLocaleString()} 个`),
          h('div', { className: 'fd-stat-sub' },
            parsedPorts.unrestricted
              ? `已占用 ${usedPorts.length} 个${secretRowCount ? ` · 隐身 ${secretRowCount}` : ''}`
              : `已用 ${usedInAllowed} · 空闲 ${freePortCount.toLocaleString()}${secretRowCount ? ` · 隐身 ${secretRowCount}` : ''}`))),

        h('div', { className: 'fd-subtabs' },
          h('button', { type: 'button', className: `fd-subtab${tab === 'proxies' ? ' is-active' : ''}`, onClick: () => setTab('proxies') }, `在线隧道 (${proxies.length})`),
          h('button', { type: 'button', className: `fd-subtab${tab === 'ports' ? ' is-active' : ''}`, onClick: () => setTab('ports') }, parsedPorts.unrestricted ? `端口用途 (${infraPorts.length + portRows.length})` : `端口用途 (${parsedPorts.totalPorts}${secretRowCount ? `+${secretRowCount}` : ''})`),
          h('button', { type: 'button', className: `fd-subtab${tab === 'clients' ? ' is-active' : ''}`, onClick: () => setTab('clients') }, `已连客户端 (${clients.length})`),
          isAdmin ? h('button', { type: 'button', className: `fd-subtab${tab === 'ops' ? ' is-active' : ''}`, onClick: () => setTab('ops') }, '运维与日志') : null,
          isAdmin ? h('button', { type: 'button', className: `fd-subtab${tab === 'config' ? ' is-active' : ''}`, onClick: () => setTab('config') }, 'frps.toml') : null,
          isLoggedIn && node.hubRole === 'admin' ? h('button', { type: 'button', className: `fd-subtab${tab === 'users' ? ' is-active' : ''}`, onClick: () => setTab('users') }, '账号管理') : null,
          isLoggedIn ? h('button', { type: 'button', className: `fd-subtab${tab === 'account' ? ' is-active' : ''}`, onClick: () => setTab('account') }, '我的账号') : null),

        tab === 'proxies' ? h('div', null,
          h('div', { className: 'fd-row fd-between', style: { marginBottom: '8px' } },
            h('div', { className: 'fd-row', style: { gap: '8px' } },
              h('span', { className: 'fd-muted fd-xs' },
                usedPorts.length
                  ? `已占用 ${usedPorts.length} 个远程端口${usedPorts.length <= 6 ? `（${usedPorts.join(', ')}）` : ''}${secretRowCount ? ` · 另含 ${secretRowCount} 条隐身隧道` : ''}`
                  : (secretRowCount ? `暂无公网映射端口 · 当前 ${secretRowCount} 条隐身隧道在线` : '暂无已占用远程端口')),
              h('button', { type: 'button', className: 'fd-link-btn', onClick: () => setTab('ports') }, '查看全部端口用途 ›')),
            isAdmin ? h('button', {
              type: 'button',
              className: 'fd-btn fd-btn-xs',
              onClick: async () => {
                try {
                  await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/proxies/offline`, { method: 'DELETE' });
                  notify('已清理离线隧道', 'ok');
                  loadOverview();
                } catch (err) { notify(err.message, 'err'); }
              },
            }, '清理离线隧道') : null),
          h('div', { className: 'fd-table-wrap' },
            h('table', { className: 'fd-table' },
              h('thead', null, h('tr', null, ['隧道名', '类型', '状态', '远端端口 / 域名', '端口用途 / 来源', '连接数', '今日入 / 出', '操作'].map(c => h('th', { key: c }, c)))),
              h('tbody', null, proxies.length ? proxies.map(p => {
                const rp = Number(p.conf?.remotePort || 0);
                const t = String(p.type || '').toLowerCase();
                const isSecret = !rp && (t === 'stcp' || t === 'xtcp' || t === 'sudp');
                const remote = rp ? `:${rp}` : ((p.conf?.customDomains || []).join(', ') || p.conf?.subdomain || (isSecret ? '隐身（无公网口）' : '-'));
                const noteKey = rp ? String(rp) : `${t}:${p.name}`;
                const clientHost = clientHostById.get(String(p.clientID || '')) || '';
                const customNote = String(nodeNotes[noteKey] || '').trim();
                const autoPurpose = inferFrpTunnelPurpose(p, clientHost);
                const purposeText = customNote || autoPurpose;
                return h('tr', { key: `${p.type}:${p.name}` },
                  h('td', { className: 'fd-mono fd-strong' }, p.name),
                  h('td', null, h('span', { className: `fd-badge ${protoBadgeClass(p.type)}` }, String(p.type || '').toUpperCase())),
                  h('td', null, h('span', { className: `fd-badge ${p.status === 'online' ? 'fd-badge-ok' : 'fd-badge-subtle'}` },
                    h('span', { className: `fd-dot-sm ${p.status === 'online' ? 'is-ok' : 'is-subtle'}` }), p.status)),
                  h('td', { className: 'fd-mono' }, remote),
                  h('td', null,
                    h('div', { className: 'fd-xs' }, purposeText),
                    clientHost && customNote ? h('div', { className: 'fd-muted fd-mono fd-xs' }, clientHost) : null),
                  h('td', { className: 'fd-mono' }, String(p.curConns || 0)),
                  h('td', { className: 'fd-mono fd-muted' }, `${formatBytes(p.todayTrafficIn)} / ${formatBytes(p.todayTrafficOut)}`),
                  h('td', null, h('button', {
                    type: 'button',
                    className: 'fd-btn fd-btn-ghost fd-btn-xs',
                    onClick: () => openPortNoteEditor({
                      key: noteKey,
                      title: rp ? `编辑端口 :${rp}（${p.name}）用途` : `编辑隧道 ${p.name}（${t.toUpperCase()}）用途`,
                      autoPurpose,
                      currentNote: customNote,
                    }),
                  }, '编辑用途')));
              }) : h('tr', null, h('td', { colSpan: 8, className: 'fd-muted fd-center' }, '当前暂无在线隧道')))))) : null,

        tab === 'ports' ? h('div', { className: 'fd-stack', style: { gap: '12px' } },
          h('div', { className: 'fd-subcard fd-stack', style: { gap: '8px' } },
            h('div', { className: 'fd-row fd-between' },
              h('div', null,
                h('div', { className: 'fd-strong' }, 'FRP 自身基础端口用途（服务端 + 本机控制面）'),
                h('div', { className: 'fd-muted fd-xs' }, '展示 frps 核心接入、Hub 控制面与本机服务所占端口，避免与 EasyTier 等其他服务冲突。')),
              h('span', { className: 'fd-badge fd-badge-subtle fd-mono' }, `${infraPorts.length} 个基础端口`)),
            h('div', { className: 'fd-table-wrap' },
              h('table', { className: 'fd-table' },
                h('thead', null, h('tr', null, ['归属', '协议 / 地址', '端口用途', '状态', '操作'].map(c => h('th', { key: c }, c)))),
                h('tbody', null, infraPorts.map(ip => h('tr', { key: ip.key },
                  h('td', null, h('span', { className: `fd-badge ${ip.scopeBadge}` }, ip.scopeLabel)),
                  h('td', { className: 'fd-mono fd-strong' },
                    h('span', { className: 'fd-badge fd-badge-subtle', style: { marginRight: '6px' } }, ip.proto),
                    ip.addr),
                  h('td', null,
                    h('div', { className: 'fd-xs' }, ip.purpose),
                    ip.isCustom ? h('span', { className: 'fd-badge fd-badge-info', style: { marginTop: '3px' } }, '自定义备注') : null),
                  h('td', null, h('span', { className: `fd-badge ${ip.stateOk ? 'fd-badge-ok' : 'fd-badge-warn'}` }, ip.stateText)),
                  h('td', null, h('div', { className: 'fd-actions' },
                    h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => copyText(ip.addr, notify) }, '复制地址'),
                    h('button', {
                      type: 'button',
                      className: 'fd-btn fd-btn-ghost fd-btn-xs',
                      onClick: () => openPortNoteEditor({
                        key: ip.key,
                        title: `编辑基础端口 ${ip.addr} 用途`,
                        autoPurpose: ip.defaultPurpose,
                        currentNote: ip.customNote,
                      }),
                    }, '编辑用途'))))))))),

          parsedPorts.unrestricted
            ? h('div', { className: 'fd-alert fd-alert-ok', style: { marginBottom: 0 } },
              `当前服务端未限制 allowPorts（所有未被系统占用的端口均可用于映射）；当前已占用 ${usedPorts.length} 个端口。`)
            : null,
          h('div', { className: 'fd-port-toolbar' },
            h('div', { className: 'fd-actions' },
              [
                ['all', `全部 (${portRows.length})`],
                ['used', `已占用 (${portRows.filter(r => r.status === 'used').length})`],
                ['free', `空闲 (${portRows.filter(r => r.status === 'free').length})`],
                ...(secretRowCount ? [['secret', `隐身隧道 (${secretRowCount})`]] : []),
              ].map(([id, label]) => h('button', {
                key: id,
                type: 'button',
                className: `fd-filter-pill${portFilter === id ? ' is-active' : ''}`,
                onClick: () => setPortFilter(id),
              }, label))),
            h('div', { className: 'fd-port-search-wrap' },
              h('input', {
                className: 'fd-input fd-port-search',
                type: 'search',
                placeholder: '搜索端口、隧道、主机或用途…',
                value: portQuery,
                onChange: e => setPortQuery(e.target.value),
              }),
              allowPortsRaw ? h('button', {
                type: 'button',
                className: 'fd-btn fd-btn-xs',
                onClick: () => copyText(allowPortsRaw, notify),
              }, h(Icon, { name: 'copy', size: 12 }), '复制允许端口') : null)),
          h('div', { className: 'fd-table-wrap fd-port-table-wrap' },
            h('table', { className: 'fd-table' },
              h('thead', null, h('tr', null, ['端口 / 端口段', '状态', '占用隧道 / 来源主机', '端口用途', '操作'].map(c => h('th', { key: c }, c)))),
              h('tbody', null, filteredPortRows.length ? filteredPortRows.map(row => h('tr', { key: row.key },
                h('td', { className: 'fd-mono fd-strong' },
                  row.kind === 'secret'
                    ? h('div', { className: 'fd-row', style: { gap: '6px' } },
                      h('span', { className: 'fd-badge fd-badge-purple' }, row.proto),
                      h('span', { className: 'fd-xs' }, row.label))
                    : [
                      row.label,
                      row.kind === 'range' ? h('span', { key: 'cnt', className: 'fd-muted fd-xs', style: { marginLeft: '6px', fontWeight: 400 } }, `(${row.count.toLocaleString()} 个)`) : null,
                      row.extra ? h('span', { key: 'ext', className: 'fd-badge fd-badge-warn', style: { marginLeft: '6px' } }, '范围外') : null,
                    ]),
                h('td', null,
                  row.kind === 'range'
                    ? h('span', { className: `fd-badge ${row.usedEntries.length ? 'fd-badge-info' : 'fd-badge-subtle'}` },
                      row.usedEntries.length ? `已用 ${row.usedEntries.length} / ${row.count.toLocaleString()}` : '全部空闲')
                    : row.kind === 'secret'
                      ? h('span', { className: `fd-badge ${row.online ? 'fd-badge-ok' : 'fd-badge-subtle'}` },
                        h('span', { className: `fd-dot-sm ${row.online ? 'is-ok' : 'is-subtle'}` }),
                        row.online ? '隐身在线' : '离线')
                      : h('span', { className: `fd-badge ${row.status === 'used' ? 'fd-badge-ok' : 'fd-badge-subtle'}` },
                        h('span', { className: `fd-dot-sm ${row.status === 'used' ? 'is-ok' : 'is-subtle'}` }),
                        row.status === 'used' ? '已占用' : '空闲')),
                h('td', { className: 'fd-mono fd-xs' },
                  row.kind === 'range'
                    ? (row.usedEntries.length
                      ? h('div', { className: 'fd-port-chips' },
                        row.usedEntries.slice(0, 6).map(u => h('span', { key: u.portStr, className: 'fd-port-chip fd-mono' }, `:${u.portStr} ${u.name}`)),
                        row.usedEntries.length > 6 ? h('span', { className: 'fd-port-chip is-more' }, `+${row.usedEntries.length - 6}`) : null)
                      : h('span', { className: 'fd-muted' }, '-'))
                    : (row.usedBy
                      ? h('div', null,
                        h('div', { className: 'fd-strong' }, row.usedBy),
                        row.clientHost ? h('div', { className: 'fd-muted' }, row.clientHost) : null)
                      : h('span', { className: 'fd-muted' }, '-'))),
                h('td', null,
                  h('div', { className: 'fd-xs' }, row.purpose || '-'),
                  row.isCustom ? h('span', { className: 'fd-badge fd-badge-info', style: { marginTop: '3px' } }, '自定义') : null),
                h('td', null, h('div', { className: 'fd-actions' },
                  row.kind === 'port'
                    ? [
                      h('button', { key: 'addr', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => copyText(`${node.host}:${row.copyPort}`, notify) }, '复制地址'),
                      h('button', { key: 'note', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => openPortNoteEditor({ key: row.noteKey, title: `编辑端口 ${row.label} 用途`, autoPurpose: row.autoPurpose, currentNote: row.customNote }) }, '编辑用途'),
                    ]
                    : [
                      h('button', { key: 'copy', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => copyText(row.copyPort, notify) }, row.kind === 'secret' ? '复制隧道名' : '复制范围'),
                      h('button', { key: 'note', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => openPortNoteEditor({ key: row.noteKey, title: `编辑 ${row.kind === 'secret' ? row.usedBy : row.label} 用途`, autoPurpose: row.autoPurpose, currentNote: row.customNote }) }, '编辑用途'),
                    ]))))
                : h('tr', null, h('td', { colSpan: 5, className: 'fd-muted fd-center' },
                  normalizedPortQuery || portFilter !== 'all' ? '没有匹配的端口记录' : '暂无端口记录')))))) : null,

        tab === 'clients' ? h('div', { className: 'fd-table-wrap' },
          h('table', { className: 'fd-table' },
            h('thead', null, h('tr', null, ['客户端 ID', '主机名', '来源 IP', '版本', '状态'].map(c => h('th', { key: c }, c)))),
            h('tbody', null, clients.length ? clients.map(c => h('tr', { key: c.key || c.clientID },
              h('td', { className: 'fd-mono fd-strong' }, c.clientID || c.key),
              h('td', null, c.hostname || '-'),
              h('td', { className: 'fd-mono' }, c.clientIP || '-'),
              h('td', { className: 'fd-mono fd-muted' }, c.version || '-'),
              h('td', null, h('span', { className: `fd-badge ${c.online ? 'fd-badge-ok' : 'fd-badge-subtle'}` },
                h('span', { className: `fd-dot-sm ${c.online ? 'is-ok' : 'is-subtle'}` }), c.online ? 'online' : 'offline'))))
              : h('tr', null, h('td', { colSpan: 5, className: 'fd-muted fd-center' }, '暂无已连接客户端'))))) : null,

        tab === 'ops' && isAdmin ? h('div', null,
          h('div', { className: 'fd-actions', style: { marginBottom: '10px' } },
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(busy), onClick: () => svcAction('status') }, '查看状态'),
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(busy), onClick: () => svcAction('restart') }, '重启 frps'),
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(busy), onClick: () => svcAction('start') }, '启动'),
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(busy), onClick: () => svcAction('stop') }, '停止'),
            h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: Boolean(busy), onClick: fetchLogs }, h(Icon, { name: 'terminal', size: 12 }), '拉取日志')),
          h(TerminalBox, { title: `远端运维输出 · ${node.name}`, text: opsOut, onCopy: txt => copyText(txt, notify) })) : null,

        tab === 'config' && isAdmin ? h('div', null,
          h('div', { className: 'fd-row fd-between', style: { marginBottom: '8px' } },
            h('span', { className: 'fd-muted fd-xs' }, '保存前在远端自动执行 frps verify 校验语法，通过后自动重启生效'),
            h('div', { className: 'fd-actions' },
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: loadConfig }, '重新读取'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: !cfgLoaded || busy === 'saveCfg', onClick: saveConfig }, busy === 'saveCfg' ? '保存中…' : '校验保存并重启'))),
          h('textarea', { className: 'fd-textarea fd-mono fd-code-editor', rows: 14, spellCheck: false, value: cfgText, onChange: e => setCfgText(e.target.value) })) : null,

        tab === 'users' && isLoggedIn && node.hubRole === 'admin' ? h('div', null,
          h('div', { className: 'fd-row fd-between', style: { marginBottom: '8px' } },
            h('span', { className: 'fd-muted fd-xs' }, '管理员可调整角色与启停状态；新增账号请通过 SSH 注册'),
            h('div', { className: 'fd-actions' },
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onOpenSSHReg(node) }, h(Icon, { name: 'plus', size: 12 }), 'SSH 注册新账号'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: loadUsers }, usersLoading ? '刷新中…' : '刷新'))),
          h('div', { className: 'fd-table-wrap' },
            h('table', { className: 'fd-table' },
              h('thead', null, h('tr', null, ['用户名', '角色', '状态', '创建时间', '操作'].map(c => h('th', { key: c }, c)))),
              h('tbody', null, users.length ? users.map(u => {
                const isMe = u.username === node.hubUsername;
                return h('tr', { key: u.id },
                  h('td', { className: 'fd-mono fd-strong' }, u.username, isMe ? h('span', { className: 'fd-badge fd-badge-subtle', style: { marginLeft: '6px' } }, '当前') : null),
                  h('td', null, h('span', { className: `fd-badge ${u.role === 'admin' ? 'fd-badge-ok' : 'fd-badge-info'}` }, u.role === 'admin' ? '管理员' : '普通用户')),
                  h('td', null, h('span', { className: `fd-badge ${u.disabled ? 'fd-badge-err' : 'fd-badge-ok'}` }, u.disabled ? '已停用' : '正常')),
                  h('td', { className: 'fd-mono fd-xs fd-muted' }, formatTime(u.createdAt)),
                  h('td', null, h('div', { className: 'fd-actions' },
                    u.role === 'admin'
                      ? h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => updateUser(u.id, { role: 'user' }, '已改为普通用户') }, '降为普通')
                      : h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => updateUser(u.id, { role: 'admin' }, '已设为管理员') }, '设为管理员'),
                    u.disabled
                      ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => updateUser(u.id, { disabled: false }, '已启用账号') }, '启用')
                      : h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => updateUser(u.id, { disabled: true }, '已停用账号') }, '停用'),
                    !isMe ? h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', onClick: () => deleteUser(u) }, '删除') : null)));
              }) : h('tr', null, h('td', { colSpan: 5, className: 'fd-muted fd-center' }, '暂无账号')))))) : null,

        tab === 'account' && isLoggedIn ? h('div', { className: 'fd-grid-2' },
          h('div', { className: 'fd-subcard' },
            h('h4', null, '当前账号信息'),
            h('div', { className: 'fd-kv-list' },
              h('div', null, h('span', { className: 'fd-muted fd-xs' }, '用户名'), h('div', { className: 'fd-mono fd-strong' }, node.hubUsername || '-')),
              h('div', null, h('span', { className: 'fd-muted fd-xs' }, '角色'), h('div', null, node.hubRole === 'admin' ? '管理员 (admin)' : '普通用户 (user)')),
              h('div', null, h('span', { className: 'fd-muted fd-xs' }, 'FRPC 隧道前缀'), h('div', { className: 'fd-mono' }, node.frpcUser ? `${node.frpcUser}.*` : '-')),
              h('div', null, h('span', { className: 'fd-muted fd-xs' }, 'TLS 指纹'), h('div', { className: 'fd-mono fd-xs fd-break fd-muted' }, node.hubCertFingerprint || '-'))),
            h('div', { className: 'fd-actions', style: { marginTop: '14px' } },
              h('button', {
                type: 'button',
                className: 'fd-btn fd-btn-xs',
                onClick: async () => {
                  if (!window.confirm('重置个人 FRPC Token 后，本机客户端将自动热更新。继续？')) return;
                  try {
                    await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/frpc-token/rotate`, { method: 'POST' });
                    notify('个人 FRPC Token 已重置并同步', 'ok');
                    onRefreshNodes();
                  } catch (err) { notify(err.message, 'err'); }
                },
              }, '重置 FRPC Token'),
              h('button', {
                type: 'button',
                className: 'fd-btn fd-btn-danger fd-btn-xs',
                onClick: async () => {
                  if (!window.confirm('确认退出此远程服务端账号？')) return;
                  try {
                    await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/logout`, { method: 'POST' });
                    notify('已退出账号', 'ok');
                    await onRefreshNodes();
                    loadOverview();
                  } catch (err) { notify(err.message, 'err'); }
                },
              }, '退出账号'))),
          h('form', {
            className: 'fd-subcard',
            onSubmit: async e => {
              e.preventDefault();
              try {
                await apiFetch(`${API}/nodes/${encodeURIComponent(node.id)}/hub/password`, {
                  method: 'POST',
                  body: { oldPassword: oldPass, newPassword: newPass },
                });
                setOldPass('');
                setNewPass('');
                notify('远程账号密码已更新（其他设备旧会话已吊销）', 'ok');
              } catch (err) { notify(err.message, 'err'); }
            },
          },
            h('h4', null, '修改远程账号密码'),
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, '原密码'),
              h('input', { className: 'fd-input', type: 'password', required: true, value: oldPass, onChange: e => setOldPass(e.target.value) })),
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, '新密码（至少 6 位）'),
              h('input', { className: 'fd-input', type: 'password', required: true, minLength: 6, value: newPass, onChange: e => setNewPass(e.target.value) })),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary fd-btn-xs', style: { marginTop: '4px' } }, '更新密码'))) : null,

        noteModal ? h(Modal, {
          title: noteModal.title || '编辑端口用途',
          subtitle: noteModal.autoPurpose ? `自动识别：${noteModal.autoPurpose}` : '保存后持久化至本机 ~/.frpdeck/port-notes.json',
          onClose: () => { if (!noteSaving) setNoteModal(null); },
        },
        h('form', { className: 'fd-stack', onSubmit: e => handleSavePortNote(e, false) },
          h('label', { className: 'fd-field' },
            h('span', { className: 'fd-label' }, '端口用途说明（留空保存将恢复自动识别）'),
            h('input', {
              className: 'fd-input',
              maxLength: 240,
              placeholder: noteModal.autoPurpose || '例如：B860M Orca 远程接入 (→ 6768)',
              value: noteModal.value,
              onChange: e => setNoteModal(prev => (prev ? { ...prev, value: e.target.value } : null)),
            })),
          h('div', { className: 'fd-actions', style: { justifyContent: 'flex-end' } },
            noteModal.value ? h('button', {
              type: 'button',
              className: 'fd-btn fd-btn-ghost fd-btn-xs',
              disabled: noteSaving,
              onClick: () => handleSavePortNote(null, true),
            }, '恢复自动识别') : null,
            h('button', {
              type: 'button',
              className: 'fd-btn fd-btn-xs',
              disabled: noteSaving,
              onClick: () => setNoteModal(null),
            }, '取消'),
            h('button', {
              type: 'submit',
              className: 'fd-btn fd-btn-primary fd-btn-xs',
              disabled: noteSaving,
            }, noteSaving ? '保存中…' : '保存用途')))) : null);
    }

    // ---------- Optional Decoupled @wgq/dsh-auth Pickers ----------
    function AuthHubSshPicker({ authHub, value, onChange, onRefresh }) {
      if (!authHub || !authHub.available) return null;
      const hosts = Array.isArray(authHub.sshHosts) ? authHub.sshHosts : [];
      const selected = hosts.find(x => x.id === value) || null;
      return h('div', { className: 'fd-subcard', style: { marginBottom: '12px' } },
        h('div', { className: 'fd-row fd-between', style: { marginBottom: '6px' } },
          h('span', { className: 'fd-label', style: { marginBottom: 0 } }, '从凭据中心选择 SSH 云服务器（支持多台切换 · 浏览器零明文）'),
          onRefresh ? h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: onRefresh }, '刷新') : null),
        authHub.unlocked
          ? h('div', null,
            h('select', { className: 'fd-select', value: value || '', onChange: e => onChange(e.target.value) },
              h('option', { value: '' }, '手动填写 SSH 连接信息'),
              hosts.map(item => h('option', { key: item.id, value: item.id },
                `${item.name} (${item.user}@${item.host}:${item.port})${item.isDefault ? ' ★默认' : ''}${item.authMethods && item.authMethods.length ? ` · ${item.authMethods.join('/')}` : ''}`))),
            selected
              ? h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '6px' } },
                `已选主机：${selected.name} (${selected.user}@${selected.host}:${selected.port}) · 密码/私钥将在服务端安全注入`)
              : (hosts.length === 0 ? h('div', { className: 'fd-muted fd-xs', style: { marginTop: '6px' } }, '凭据中心已解锁，但尚未录入 SSH 服务器。') : null))
          : h('div', { className: 'fd-muted fd-xs' }, '已检测到凭据中心（当前未解锁）：请先在左侧「凭据中心」主密码登录后点击刷新，或在下方手动填写。'));
    }

    function AuthHubAccountPicker({ authHub, value, onChange, onRefresh }) {
      if (!authHub || !authHub.available) return null;
      const accounts = Array.isArray(authHub.accounts) ? authHub.accounts : [];
      const selected = accounts.find(x => x.id === value) || null;
      return h('div', { className: 'fd-subcard', style: { marginBottom: '12px' } },
        h('div', { className: 'fd-row fd-between', style: { marginBottom: '6px' } },
          h('span', { className: 'fd-label', style: { marginBottom: 0 } }, '从凭据中心选择登录账号（专属 / 通用满足字段均可选用）'),
          onRefresh ? h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: onRefresh }, '刷新') : null),
        authHub.unlocked
          ? h('div', null,
            h('select', { className: 'fd-select', value: value || '', onChange: e => onChange(e.target.value) },
              h('option', { value: '' }, '手动输入用户名与密码'),
              accounts.map(a => h('option', { key: a.id, value: a.id },
                `${a.matchTier === 'exact-service' ? '[专属] ' : '[通用可用] '}${a.name} (${a.username}${a.endpoint ? ` @ ${a.endpoint}` : ''})${a.isDefault ? ' ★默认' : ''}`))),
            selected
              ? h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '6px' } },
                `将由凭据中心在服务端安全注入：${selected.username}${selected.endpoint ? ` @ ${selected.endpoint}` : ''}（浏览器不接触明文密码）`)
              : (accounts.length === 0 ? h('div', { className: 'fd-muted fd-xs', style: { marginTop: '6px' } }, '凭据中心暂无包含用户名与密码的可用账号。') : null))
          : h('div', { className: 'fd-muted fd-xs' }, '已检测到凭据中心（当前未解锁）：请先在左侧「凭据中心」主密码登录后点击刷新，或在下方手动填写。'));
    }

    // ---------- Deploy & Backup Restore Tab ----------
    function DeployTab({ store, initialPrefill, onConsumePrefill, onOpenHubLogin, onOpenSSHReg, onOpenSSHUninstall, onOpenViewer, onGotoNode, notify }) {
      const [target, setTarget] = useState('ssh');
      const [deployMode, setDeployMode] = useState('fresh');
      const [backupId, setBackupId] = useState('');
      const [sshProfileId, setSshProfileId] = useState('');
      const [name, setName] = useState('');
      const [host, setHost] = useState('');
      const [sshPort, setSshPort] = useState('22');
      const [sshUser, setSshUser] = useState('root');
      const [sshPassword, setSshPassword] = useState('');
      const [sudoPassword, setSudoPassword] = useState('');
      const [sshKey, setSshKey] = useState('');
      const [sshKeyPass, setSshKeyPass] = useState('');
      const [sshInsecure, setSshInsecure] = useState(false);
      const [saveSsh, setSaveSsh] = useState(false);
      const [bindPort, setBindPort] = useState('7000');
      const [mgmtPort, setMgmtPort] = useState('7500');
      const [token, setToken] = useState('');
      const [allowPorts, setAllowPorts] = useState('');
      const [vhostHttpPort, setVhostHttpPort] = useState('');
      const [vhostHttpsPort, setVhostHttpsPort] = useState('');
      const [subdomainHost, setSubdomainHost] = useState('');
      const [frpVersion, setFrpVersion] = useState('');
      const [openFirewall, setOpenFirewall] = useState(true);
      const [tlsOnly, setTlsOnly] = useState(false);
      const [allowLegacy, setAllowLegacy] = useState(false);
      const [initUsername, setInitUsername] = useState('');
      const [initPassword, setInitPassword] = useState('');
      const [initRole, setInitRole] = useState('admin');
      const [scanInfo, setScanInfo] = useState(null);
      const [scanBusy, setScanBusy] = useState(false);
      const [deployBusy, setDeployBusy] = useState(false);
      const [jobStatus, setJobStatus] = useState('idle');
      const [deployLog, setDeployLog] = useState('填写连接信息后点击「一键部署」...');
      const [deployResult, setDeployResult] = useState(null);
      const stopStreamRef = useRef(null);

      useEffect(() => () => { if (stopStreamRef.current) stopStreamRef.current(); }, []);

      useEffect(() => {
        if (!initialPrefill) return;
        setTarget('ssh');
        if (initialPrefill.deployMode) setDeployMode(initialPrefill.deployMode);
        if (initialPrefill.backupId) setBackupId(initialPrefill.backupId);
        if (initialPrefill.host !== undefined) setHost(initialPrefill.host);
        if (initialPrefill.sshPort) setSshPort(String(initialPrefill.sshPort));
        if (initialPrefill.sshUser) setSshUser(initialPrefill.sshUser);
        onConsumePrefill();
      }, [initialPrefill, onConsumePrefill]);

      const local = target === 'local';
      const restoreMode = !local && deployMode === 'restore';
      const selectedBackup = restoreMode ? store.backups.find(b => b.id === backupId) : null;
      const emb = store.meta?.embedded;
      const authHub = store.meta?.authHub || null;
      const selectedAuthSsh = !local && authHub?.unlocked
        ? (authHub.sshHosts || []).find(s => s.id === sshProfileId) || null
        : null;
      const effectiveHost = selectedAuthSsh ? selectedAuthSsh.host : host.trim();
      const effectiveSshPort = selectedAuthSsh ? (selectedAuthSsh.port || 22) : (Number(sshPort) || 22);
      const effectiveSshUser = selectedAuthSsh ? (selectedAuthSsh.user || 'root') : (sshUser.trim() || 'root');

      useEffect(() => {
        if (restoreMode && !backupId && store.backups.length === 1) {
          setBackupId(store.backups[0].id);
        }
      }, [restoreMode, backupId, store.backups]);

      useEffect(() => {
        if (selectedBackup && !selectedBackup.hubEnabled) {
          setAllowLegacy(true);
        }
      }, [selectedBackup]);

      function buildPayload() {
        const useBak = restoreMode && Boolean(backupId);
        const skipInit = local || (useBak && selectedBackup && selectedBackup.hubEnabled);
        return {
          name: name.trim() || (selectedAuthSsh ? selectedAuthSsh.name : ''),
          ...(selectedAuthSsh
            ? {
                sshProfileId: selectedAuthSsh.id,
                sudoPassword,
              }
            : {
                host: host.trim(),
                sshPort: Number(sshPort) || 22,
                sshUser: sshUser.trim() || 'root',
                sshPassword,
                sudoPassword,
                sshKey: sshKey.trim(),
                sshKeyPass,
                sshInsecure,
              }),
          saveSsh,
          bindPort: useBak ? 0 : (Number(bindPort) || 7000),
          dashboardPort: useBak ? 0 : (Number(mgmtPort) || 7500),
          hubPort: useBak ? 0 : (Number(mgmtPort) || 7500),
          token: useBak ? '' : token.trim(),
          allowPorts: useBak ? '' : allowPorts.trim(),
          vhostHttpPort: useBak ? 0 : (Number(vhostHttpPort) || 0),
          vhostHttpsPort: useBak ? 0 : (Number(vhostHttpsPort) || 0),
          subdomainHost: useBak ? '' : subdomainHost.trim(),
          frpVersion: useBak ? '' : frpVersion.trim(),
          openFirewall,
          tlsOnly: useBak ? false : tlsOnly,
          enableHub: !local,
          noRedeploy: !local,
          allowLegacyTokenClients: !local && allowLegacy,
          backupId: useBak ? backupId : '',
          initUsername: skipInit ? '' : initUsername.trim(),
          initPassword: skipInit ? '' : initPassword,
          initRole: skipInit ? '' : initRole,
          local,
        };
      }

      async function handleImportFile(ev) {
        const file = ev.target.files && ev.target.files[0];
        ev.target.value = '';
        if (!file) return;
        if (file.size > 4 * 1024 * 1024) { notify('备份文件过大（上限 4MB）', 'err'); return; }
        try {
          const content = await file.text();
          const imported = await apiFetch(`${API}/backups/import`, {
            method: 'POST',
            body: { filename: file.name, content },
          });
          notify(`已导入备份：${imported.name}`, 'ok');
          await refreshAll();
          setDeployMode('restore');
          setBackupId(imported.id);
        } catch (err) {
          notify(`导入失败: ${err.message}`, 'err');
        }
      }

      async function handlePreviewBackup() {
        if (!selectedBackup) return;
        try {
          const d = await apiFetch(`${API}/backups/${encodeURIComponent(selectedBackup.id)}`);
          const header = [
            `# 备份 ID: ${d.id}`,
            `# 名称: ${d.name}`,
            `# 原主机: ${d.sourceHost || '-'}`,
            `# 端口: bindPort=${d.bindPort}, hubPort=${d.hubPort || '-'}, allowPorts=${d.allowPorts || '不限制'}`,
            `# Hub 数据: 启用=${d.hubEnabled}, 账号数=${d.userCount}, 含原TLS证书=${d.hasTlsCert}`,
            '',
          ].join('\n');
          onOpenViewer(`备份配置预览 · ${d.name}`, header + (d.frpsToml || '(无 frps.toml)'));
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      async function handleDeleteBackup() {
        if (!selectedBackup) return;
        if (!window.confirm(`确认删除本地备份「${selectedBackup.name}」吗？`)) return;
        try {
          await apiFetch(`${API}/backups/${encodeURIComponent(selectedBackup.id)}`, { method: 'DELETE' });
          notify('备份已删除', 'ok');
          setBackupId('');
          await refreshAll();
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      async function handleTestSSH() {
        const body = buildPayload();
        if (!body.local && !body.host && !body.sshProfileId) { notify('请先填写服务器 IP / 域名（或从凭据中心选择 SSH 主机）', 'err'); return; }
        setScanBusy(true);
        setScanInfo(null);
        try {
          const info = await apiFetch(`${API}/deploy/test-ssh`, { method: 'POST', body });
          setScanInfo({ ok: true, info });
          notify(body.local ? `本机探查完成 (${info.os}/${info.arch})` : `SSH 连接成功：${info.user}@${effectiveHost} (${info.os}/${info.arch})`, 'ok');
        } catch (err) {
          setScanInfo({ ok: false, error: err.message });
          notify(err.message, 'err');
        } finally {
          setScanBusy(false);
        }
      }

      async function handleDeploySubmit(e) {
        e.preventDefault();
        if (restoreMode && !backupId) {
          notify('请先选择本地备份，或点击「导入备份文件」选择 .json / frps.toml', 'err');
          return;
        }
        const body = { ...buildPayload(), async: true };
        if (stopStreamRef.current) stopStreamRef.current();
        setDeployBusy(true);
        setJobStatus('running');
        setDeployLog('');
        setDeployResult(null);
        setScanInfo(null);
        try {
          const { jobId } = await apiFetch(`${API}/deploy/server`, { method: 'POST', body });
          stopStreamRef.current = streamJob(
            jobId,
            (text, replace) => setDeployLog(prev => (replace ? text : prev + text)),
            d => {
              setDeployBusy(false);
              if (d.status === 'success' && d.result) {
                setJobStatus('success');
                setDeployResult(d.result);
                refreshAll();
                notify('服务端部署完成并已自动纳管', 'ok');
              } else {
                setJobStatus('failed');
                setDeployLog(prev => `${prev}\n[ERROR] ${d.error || '未知错误'}\n`);
                if (d.details?.scan) {
                  setScanInfo({ ok: true, info: { scan: d.details.scan } });
                }
                notify(`部署失败: ${d.error || ''}`, 'err');
              }
            },
          );
        } catch (err) {
          setDeployBusy(false);
          setJobStatus('failed');
          notify(err.message, 'err');
        }
      }

      const scan = scanInfo?.info?.scan;
      const sameHostRestore = selectedBackup && selectedBackup.sourceHost && effectiveHost.toLowerCase() === selectedBackup.sourceHost.toLowerCase();

      return h('div', { className: 'fd-stack' },
        emb && emb.frpVersion && (emb.frps || []).length
          ? h('div', { className: 'fd-banner-ok' },
            h('span', { className: 'fd-banner-icon' }, h(Icon, { name: 'shield', size: 16 })),
            h('div', null,
              h('strong', null, `已内置离线服务端 · frps v${emb.frpVersion} + 精简版 Hub`),
              h('div', { className: 'fd-muted fd-xs' }, `支持 ${emb.frps.join(' / ')}，部署直接由本机推送并校验 SHA256，无需临时访问 GitHub 下载。`)))
          : null,

        h('form', { className: 'fd-card fd-form-card', onSubmit: handleDeploySubmit },
          h('div', { className: 'fd-step-head' },
            h('span', { className: 'fd-step-num' }, '1'),
            h('h4', null, '部署目标')),
          h('div', { className: 'fd-switch-row' },
            h('label', { className: `fd-switch-card${target === 'ssh' ? ' is-selected' : ''}` },
              h('input', { type: 'radio', name: 'fd-target', checked: target === 'ssh', onChange: () => { setTarget('ssh'); setSaveSsh(false); setScanInfo(null); } }),
              h('div', null, h('strong', null, '远程服务器（SSH）'), h('div', { className: 'fd-muted fd-xs' }, '先探查、不可重复部署，联合部署 frps + frpdeck-hub'))),
            h('label', { className: `fd-switch-card${target === 'local' ? ' is-selected' : ''}` },
              h('input', { type: 'radio', name: 'fd-target', checked: target === 'local', onChange: () => { setTarget('local'); setSaveSsh(true); setScanInfo(null); } }),
              h('div', null, h('strong', null, '本机'), h('div', { className: 'fd-muted fd-xs' }, '直接安装到当前 Linux 机器（不经过 SSH）')))),

          h('div', { className: 'fd-step-head', style: { marginTop: '18px' } },
            h('span', { className: 'fd-step-num' }, '2'),
            h('h4', null, '连接信息')),
          !local ? h(AuthHubSshPicker, { authHub, value: sshProfileId, onChange: setSshProfileId, onRefresh: refreshAll }) : null,
          h('div', { className: 'fd-grid-2' },
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, '节点备注名（可选）'),
              h('input', { className: 'fd-input', placeholder: selectedAuthSsh ? `留空使用「${selectedAuthSsh.name}」` : '如：阿里云-华南', value: name, onChange: e => setName(e.target.value) })),
            !selectedAuthSsh ? h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, local ? '本机对外地址（可选）' : '目标服务器 IP / 域名 *'),
              h('input', { className: 'fd-input', required: !local, placeholder: local ? '留空用 127.0.0.1' : '如：1.2.3.4', value: host, onChange: e => setHost(e.target.value) })) : null,
            !local && !selectedAuthSsh ? h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, 'SSH 端口'),
              h('input', { className: 'fd-input', type: 'number', value: sshPort, onChange: e => setSshPort(e.target.value) })) : null,
            !local && !selectedAuthSsh ? h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, 'SSH 用户名'),
              h('input', { className: 'fd-input', value: sshUser, onChange: e => setSshUser(e.target.value) })) : null,
            !local && !selectedAuthSsh ? h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, 'SSH 密码（或下方选私钥）'),
              h('input', { className: 'fd-input', type: 'password', value: sshPassword, onChange: e => setSshPassword(e.target.value) })) : null,
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, local ? 'Sudo 密码（非 root 且非免密时）' : (selectedAuthSsh ? 'Sudo 密码覆盖（留空沿用凭据中心）' : 'Sudo 密码（留空默认同 SSH 密码）')),
              h('input', { className: 'fd-input', type: 'password', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) }))),

          !local && !selectedAuthSsh ? h(SshKeyField, { value: sshKey, passphrase: sshKeyPass, onChangeKey: setSshKey, onChangePass: setSshKeyPass }) : null,

          h('div', { className: 'fd-row', style: { marginTop: '10px' } },
            !local && !selectedAuthSsh ? h('label', { className: 'fd-check' },
              h('input', { type: 'checkbox', checked: sshInsecure, onChange: e => setSshInsecure(e.target.checked) }), '跳过主机密钥校验') : null,
            h('label', { className: 'fd-check' },
              h('input', { type: 'checkbox', checked: saveSsh, onChange: e => setSaveSsh(e.target.checked) }),
              local ? '加密保存 sudo 密码' : '可选：加密保存 SSH 凭证到 frpdeck')),

          !local ? h('div', { style: { marginTop: '18px' } },
            h('div', { className: 'fd-step-head' },
              h('span', { className: 'fd-step-num' }, '3'),
              h('h4', null, '部署方式')),
            h('div', { className: 'fd-switch-row' },
              h('label', { className: `fd-switch-card${deployMode === 'fresh' ? ' is-selected' : ''}` },
                h('input', { type: 'radio', name: 'fd-mode', checked: deployMode === 'fresh', onChange: () => setDeployMode('fresh') }),
                h('div', null, h('strong', null, '全新部署'), h('div', { className: 'fd-muted fd-xs' }, '配置新的端口、Token 与账号'))),
              h('label', { className: `fd-switch-card${deployMode === 'restore' ? ' is-selected' : ''}` },
                h('input', { type: 'radio', name: 'fd-mode', checked: deployMode === 'restore', onChange: () => setDeployMode('restore') }),
                h('div', null, h('strong', null, '从备份恢复'), h('div', { className: 'fd-muted fd-xs' }, '选择卸载备份或导入备份文件恢复到原机 / 新服务器')))),

            restoreMode ? h('div', { className: 'fd-subcard', style: { marginTop: '10px' } },
              h('div', { className: 'fd-row', style: { alignItems: 'flex-end' } },
                h('label', { className: 'fd-field', style: { flex: 1, minWidth: 'min(100%, 220px)', marginBottom: 0 } },
                  h('span', { className: 'fd-label' }, `本地备份快照（已有 ${store.backups.length} 份）`),
                  h('select', { className: 'fd-select', value: backupId, onChange: e => setBackupId(e.target.value) },
                    h('option', { value: '' }, '（请选择备份，或点击右侧导入备份文件）'),
                    store.backups.map(b => {
                      const tag = b.hubEnabled ? `Hub:${b.hubPort || 7500}, ${b.userCount || 0}账号` : `frps.toml${b.allowPorts ? ` · ${b.allowPorts}` : ''}`;
                      return h('option', { key: b.id, value: b.id }, `${b.name} — ${b.sourceHost || '本地导入'}:${b.bindPort} (${tag})`);
                    }))),
                h('label', { className: 'fd-btn fd-btn-primary fd-btn-xs' },
                  h(Icon, { name: 'upload', size: 12 }),
                  '导入备份 (.json / .toml)',
                  h('input', { type: 'file', accept: '.json,.toml,.txt', className: 'fd-hidden', onChange: handleImportFile }))),

              selectedBackup ? h('div', { className: 'fd-actions', style: { marginTop: '10px' } },
                h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: handlePreviewBackup }, '预览配置'),
                h('a', { className: 'fd-btn fd-btn-xs', href: `${API}/backups/${encodeURIComponent(selectedBackup.id)}/export`, download: true }, h(Icon, { name: 'download', size: 12 }), '导出 (.json)'),
                h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: handleDeleteBackup }, '删除此备份')) : null,

              selectedBackup ? h('div', { className: 'fd-alert fd-alert-ok', style: { marginTop: '10px', marginBottom: 0 } },
                h('div', null, h('strong', null, `将从此备份恢复：${selectedBackup.name}`), ` (${selectedBackup.id})`),
                h('div', { className: 'fd-muted fd-xs', style: { marginTop: '3px' } },
                  `${selectedBackup.sourceHost ? `原主机 ${selectedBackup.sourceHost} · ` : ''}bindPort=${selectedBackup.bindPort}${selectedBackup.allowPorts ? ` · allowPorts=${selectedBackup.allowPorts}` : ''}${selectedBackup.hubEnabled ? ` · Hub:${selectedBackup.hubPort} · ${selectedBackup.userCount}个账号` : ' · 纯 frps.toml（自动启用 Hub 控制面与旧客户端兼容）'}`),
                h('div', { className: 'fd-xs', style: { marginTop: '4px' } },
                  selectedBackup.hubEnabled
                    ? (sameHostRestore
                      ? '同机恢复：保留原 TLS 证书指纹，其他电脑免重登自动恢复连接。'
                      : '换新服务器迁移：原样还原 frps.toml 与全部账号，并为新服务器签发独立 TLS 证书。')
                    : '将继承原绑定端口、Token 与 allowPorts，同时启用 frpdeck-hub 并在下方可顺便创建管理员账号。'))
                : h('div', { className: 'fd-muted fd-xs', style: { marginTop: '8px' } },
                  '点击右上角「导入备份」可导入从其他电脑导出的 .json 备份文件或旧的 frps.toml，填好上方目标服务器 IP 与 SSH 信息即可一键恢复。')) : null) : null,

          !restoreMode ? h('div', { style: { marginTop: '18px' } },
            h('div', { className: 'fd-step-head' },
              h('span', { className: 'fd-step-num' }, local ? '3' : '4'),
              h('h4', null, 'FRP 服务端参数')),
            h('div', { className: 'fd-grid-2' },
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, 'frps 绑定端口 (bindPort)'),
                h('input', { className: 'fd-input', type: 'number', value: bindPort, onChange: e => setBindPort(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, local ? 'Dashboard 端口' : 'Hub 管理端口 (HTTPS)'),
                h('input', { className: 'fd-input', type: 'number', value: mgmtPort, onChange: e => setMgmtPort(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '认证 Token（留空自动生成）'),
                h('input', { className: 'fd-input', placeholder: '自动生成高强度 Token', value: token, onChange: e => setToken(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '允许映射端口段 (allowPorts)'),
                h('input', { className: 'fd-input', placeholder: '如：18080-18083（留空不限制）', value: allowPorts, onChange: e => setAllowPorts(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, 'HTTP / HTTPS 虚拟主机端口（可选）'),
                h('div', { className: 'fd-split-2' },
                  h('input', { className: 'fd-input', type: 'number', placeholder: 'HTTP 如 80', value: vhostHttpPort, onChange: e => setVhostHttpPort(e.target.value) }),
                  h('input', { className: 'fd-input', type: 'number', placeholder: 'HTTPS 如 443', value: vhostHttpsPort, onChange: e => setVhostHttpsPort(e.target.value) }))),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, 'frp 版本（留空使用内置）'),
                h('input', {
                  className: 'fd-input',
                  placeholder: emb?.frpVersion ? `内置 v${emb.frpVersion}（无需临时下载）` : '留空自动使用最新版',
                  value: frpVersion,
                  onChange: e => setFrpVersion(e.target.value),
                })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '泛域名 subDomainHost（可选）'),
                h('input', { className: 'fd-input', placeholder: '如：tun.example.com', value: subdomainHost, onChange: e => setSubdomainHost(e.target.value) })))) : null,

          h('div', { className: 'fd-row', style: { marginTop: '12px' } },
            h('label', { className: 'fd-check' },
              h('input', { type: 'checkbox', checked: openFirewall, onChange: e => setOpenFirewall(e.target.checked) }), '自动放行 ufw/firewalld 端口'),
            !restoreMode ? h('label', { className: 'fd-check' },
              h('input', { type: 'checkbox', checked: tlsOnly, onChange: e => setTlsOnly(e.target.checked) }), '强制仅 TLS 连接') : null,
            !local ? h('label', { className: 'fd-check' },
              h('input', { type: 'checkbox', checked: allowLegacy, onChange: e => setAllowLegacy(e.target.checked) }), '兼容仅带 auth.token 的传统 frpc 客户端') : null),

          !local && !(restoreMode && selectedBackup && selectedBackup.hubEnabled) ? h('div', { className: 'fd-subcard', style: { marginTop: '14px' } },
            h('h4', null, '顺便注册初始账号（可选，通过本次 SSH 创建）'),
            h('div', { className: 'fd-grid-3' },
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '初始用户名'),
                h('input', { className: 'fd-input', placeholder: '如：admin', value: initUsername, onChange: e => setInitUsername(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '初始密码（至少 6 位）'),
                h('input', { className: 'fd-input', type: 'password', autoComplete: 'new-password', value: initPassword, onChange: e => setInitPassword(e.target.value) })),
              h('label', { className: 'fd-field' },
                h('span', { className: 'fd-label' }, '角色'),
                h('select', { className: 'fd-select', value: initRole, onChange: e => setInitRole(e.target.value) },
                  h('option', { value: 'admin' }, '管理员（可配置服务器）'),
                  h('option', { value: 'user' }, '普通用户（仅 FRPC）'))))) : null,

          h('div', { className: 'fd-form-footer' },
            h('button', { type: 'button', className: 'fd-btn', disabled: scanBusy || deployBusy, onClick: handleTestSSH },
              h(Icon, { name: 'activity', size: 14 }),
              scanBusy ? '探查中…' : (local ? '探查本机' : '测试连接并探查')),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: deployBusy },
              h(Icon, { name: 'rocket', size: 14 }),
              deployBusy ? '部署中…' : (restoreMode ? '从备份恢复并部署' : '一键部署服务端')))),

        scanInfo ? h('div', { className: 'fd-card' },
          h('div', { className: 'fd-card-head' },
            h('strong', null, '部署前只读探查结果'),
            h('span', {
              className: `fd-badge ${!scanInfo.ok ? 'fd-badge-err' : (scan?.alreadyDeployed || (scan?.conflicts || []).length ? 'fd-badge-err' : 'fd-badge-ok')}`,
            }, !scanInfo.ok ? '探查失败' : (scan?.alreadyDeployed ? '已部署 · 不可重复部署' : ((scan?.conflicts || []).length ? `${scan.conflicts.length} 项冲突` : '可部署')))),
          !scanInfo.ok ? h('div', { className: 'fd-alert fd-alert-err' }, scanInfo.error) : (
            scan ? h('div', null,
              scan.alreadyDeployed ? h('div', { className: 'fd-alert fd-alert-err' },
                h('strong', null, '目标机已经部署了 frps / frpdeck 服务端，不可重复部署（未修改任何文件）'),
                h('div', { className: 'fd-actions', style: { marginTop: '8px' } },
                  h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onOpenHubLogin({ host: effectiveHost, hubPort: Number(mgmtPort) || 7500, name: name || selectedAuthSsh?.name || '' }) }, '账密登录'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenSSHReg({ host: effectiveHost, sshPort: effectiveSshPort, sshUser: effectiveSshUser, sshProfileId: selectedAuthSsh?.id || '', name: name || selectedAuthSsh?.name || '' }) }, 'SSH 注册账号'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', onClick: () => onOpenSSHUninstall({ host: effectiveHost, sshPort: effectiveSshPort, sshUser: effectiveSshUser, sshProfileId: selectedAuthSsh?.id || '' }) }, 'SSH 卸载回收'))) : null,
              (scan.summary || []).length ? h(TerminalBox, { title: '探查摘要', text: scan.summary.join('\n') }) : null,
              h('div', { className: 'fd-muted fd-xs', style: { marginTop: '6px' } }, scan.methods || ''))
              : h('div', { className: 'fd-alert fd-alert-warn' }, scanInfo.info?.scanError || '目标机无 systemd，未执行探查'))) : null,

        h('div', { className: 'fd-card' },
          h('div', { className: 'fd-card-head' },
            h('div', { className: 'fd-row' },
              h(Icon, { name: 'terminal', size: 15 }),
              h('strong', null, '部署实时日志')),
            h('span', { className: `fd-badge ${jobStatus === 'success' ? 'fd-badge-ok' : (jobStatus === 'failed' ? 'fd-badge-err' : (jobStatus === 'running' ? 'fd-badge-info' : 'fd-badge-subtle'))}` },
              jobStatus === 'running' ? '部署中…' : (jobStatus === 'success' ? '部署成功' : (jobStatus === 'failed' ? '部署失败' : '等待开始')))),
          h(TerminalBox, { title: 'SSE 实时日志流', text: deployLog, tall: true, onCopy: txt => copyText(txt, notify) })),

        deployResult ? h('div', { className: 'fd-card' },
          h('div', { className: 'fd-card-head' },
            h('strong', null, '部署结果'),
            h('button', {
              type: 'button',
              className: 'fd-btn fd-btn-xs',
              onClick: () => copyText(JSON.stringify(deployResult, null, 2), notify),
            }, h(Icon, { name: 'copy', size: 12 }), '复制 JSON')),
          h('div', { className: `fd-alert ${deployResult.healthOk ? 'fd-alert-ok' : 'fd-alert-warn'}` }, deployResult.healthNote || '部署已完成'),
          h('div', { className: 'fd-grid-2 fd-kv-list' },
            h('div', null, h('span', { className: 'fd-muted fd-xs' }, '服务器地址'), h('div', { className: 'fd-mono fd-strong' }, `${deployResult.host}:${deployResult.bindPort}`)),
            h('div', null, h('span', { className: 'fd-muted fd-xs' }, 'Hub 管理地址'), h('div', { className: 'fd-mono' }, deployResult.hubUrl || deployResult.dashboardUrl || '-')),
            h('div', null, h('span', { className: 'fd-muted fd-xs' }, 'FRP 版本'), h('div', { className: 'fd-mono' }, `v${deployResult.frpVersion || '-'}`)),
            h('div', null, h('span', { className: 'fd-muted fd-xs' }, '需放行端口'), h('div', { className: 'fd-mono' }, (deployResult.portsToOpen || []).join(', ')))),
          h('div', { className: 'fd-actions', style: { marginTop: '12px' } },
            h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onGotoNode(deployResult.nodeId) }, '前往管理此节点'),
            deployResult.hubEnabled && !deployResult.registeredUser && deployResult.restoredFromBackup
              ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenHubLogin({ id: deployResult.nodeId, host: deployResult.host, hubPort: deployResult.hubPort || 7500, name: deployResult.name, hubCertFingerprint: deployResult.hubCertFingerprint || '' }) }, '用原账号密码登录')
              : null,
            deployResult.hubEnabled ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenSSHReg({ id: deployResult.nodeId, host: deployResult.host, sshPort: effectiveSshPort, sshUser: effectiveSshUser, sshProfileId: selectedAuthSsh?.id || '', name: deployResult.name }) }, '通过 SSH 注册账号') : null)) : null);
    }

    // ---------- Clients & Tunnels Tab ----------
    function ClientsTab({ store, onOpenCreateClient, onOpenAddProxy, onOpenAddVisitor, onOpenLocalDeploy, onOpenViewer, notify }) {
      async function clientAct(c, act) {
        try {
          if (act === 'start') {
            notify('正在启动内置 frpc…', 'info');
            await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/start`, { method: 'POST' });
            notify('内置客户端已启动', 'ok');
            refreshAll();
          } else if (act === 'stop') {
            await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/stop`, { method: 'POST' });
            notify('内置客户端已停止', 'ok');
            refreshAll();
          } else if (act === 'reload') {
            await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/reload`, { method: 'POST' });
            notify('已热重载隧道配置', 'ok');
            refreshAll();
          } else if (act === 'logs') {
            const res = await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/logs?lines=120`);
            onOpenViewer(`内置客户端日志 · ${c.name}`, res.logs || '(暂无日志)');
          } else if (act === 'toml') {
            const res = await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/toml`);
            onOpenViewer(`frpc.toml · ${c.name}`, res.toml || '');
          } else if (act === 'delete') {
            if (!window.confirm(`确定删除客户端「${c.name}」吗？（将先停止内置进程）`)) return;
            await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}`, { method: 'DELETE' });
            notify('客户端已删除', 'ok');
            refreshAll();
          }
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      return h('div', { className: 'fd-stack' },
        h('div', { className: 'fd-row fd-between' },
          h('span', { className: 'fd-muted fd-xs' }, '内置托管运行 frpc（支持热重载），也支持一键安装为本机 Linux systemd 开机常驻服务'),
          h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onOpenCreateClient('') }, h(Icon, { name: 'plus', size: 12 }), '新建客户端')),

        store.clients.length === 0
          ? h('div', { className: 'fd-empty' },
            h('div', { className: 'fd-empty-icon' }, h(Icon, { name: 'tunnel', size: 22 })),
            h('div', { className: 'fd-strong' }, '还没有客户端配置'),
            h('div', { className: 'fd-muted fd-xs', style: { marginTop: '4px' } }, '点击右上角「新建客户端」关联远程服务端，快速配置 TCP / HTTP / STCP 内网穿透。'))
          : store.clients.map(c => {
            const running = Boolean(c.builtin?.running);
            const localInstalled = Boolean(c.localService?.installed);
            const statusMap = {};
            for (const p of c.builtin?.proxies || []) statusMap[p.name] = p;
            return h('div', { key: c.id, className: 'fd-card' },
              h('div', { className: 'fd-card-head' },
                h('div', null,
                  h('div', { className: 'fd-row' },
                    h('span', { className: `fd-dot ${running ? 'is-ok is-pulse' : 'is-subtle'}` }),
                    h('strong', { style: { fontSize: '14px' } }, c.name),
                    c.user ? h('span', { className: 'fd-badge fd-badge-info' }, `Hub: ${c.user}`) : null,
                    h('span', { className: `fd-badge ${running ? 'fd-badge-ok' : 'fd-badge-subtle'}` }, running ? `运行中 PID ${c.builtin.pid}` : '未启动'),
                    localInstalled ? h('span', { className: `fd-badge ${c.localService.active ? 'fd-badge-info' : 'fd-badge-warn'}` }, `systemd: ${c.localService.activeState || 'installed'}`) : null),
                  h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '4px' } }, `${c.serverAddr}:${c.serverPort}${c.tlsEnable ? ' · TLS' : ''}`)),
                h('div', { className: 'fd-actions' },
                  running
                    ? [
                      h('button', { key: 'rl', type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => clientAct(c, 'reload') }, h(Icon, { name: 'refresh', size: 12 }), '热重载'),
                      h('button', { key: 'st', type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', onClick: () => clientAct(c, 'stop') }, h(Icon, { name: 'stop', size: 11 }), '停止'),
                    ]
                    : h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => clientAct(c, 'start') }, h(Icon, { name: 'play', size: 11 }), '启动内置'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenAddProxy(c.id) }, h(Icon, { name: 'plus', size: 12 }), '隧道'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenAddVisitor(c.id) }, '+ 访问器'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => clientAct(c, 'logs') }, '日志'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => clientAct(c, 'toml') }, 'TOML'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenLocalDeploy(c) }, localInstalled ? '本机服务' : '装本机服务'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => clientAct(c, 'delete') }, '删除'))),
              h('div', { className: 'fd-table-wrap' },
                h('table', { className: 'fd-table' },
                  h('thead', null, h('tr', null, ['隧道名', '类型', '本地目标', '远端暴露', '状态', '操作'].map(col => h('th', { key: col }, col)))),
                  h('tbody', null, (c.proxies || []).length ? c.proxies.map(p => {
                    const live = statusMap[p.name];
                    let remote = '-';
                    if (p.type === 'tcp' || p.type === 'udp') remote = `${c.serverAddr}:${p.remotePort}`;
                    else if (p.type === 'http' || p.type === 'https') remote = (p.customDomains || []).join(', ') || p.subdomain || '-';
                    else remote = `secret (${p.type})`;
                    return h('tr', { key: p.name },
                      h('td', { className: 'fd-mono fd-strong' }, p.name),
                      h('td', null, h('span', { className: `fd-badge ${protoBadgeClass(p.type)}` }, String(p.type || '').toUpperCase())),
                      h('td', { className: 'fd-mono' }, `${p.localIp || '127.0.0.1'}:${p.localPort}`),
                      h('td', { className: 'fd-mono' }, remote),
                      h('td', null, live ? h('span', { className: `fd-badge ${live.status === 'running' ? 'fd-badge-ok' : 'fd-badge-err'}` }, `${live.status}${live.err ? `: ${live.err}` : ''}`) : h('span', { className: 'fd-badge fd-badge-subtle' }, '-')),
                      h('td', null, h('div', { className: 'fd-actions' },
                        h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => copyText(remote, notify) }, '复制'),
                        h('button', {
                          type: 'button',
                          className: 'fd-btn fd-btn-ghost fd-btn-xs',
                          onClick: async () => {
                            try {
                              await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/proxies/${encodeURIComponent(p.name)}`, { method: 'DELETE' });
                              notify('隧道已删除', 'ok');
                              refreshAll();
                            } catch (err) { notify(err.message, 'err'); }
                          },
                        }, '删除'))));
                  }) : h('tr', null, h('td', { colSpan: 6, className: 'fd-muted fd-center' }, '暂无隧道规则，点击右上角「+ 隧道」添加'))))),
              (c.visitors || []).length ? h('div', { className: 'fd-table-wrap', style: { marginTop: '10px' } },
                h('table', { className: 'fd-table' },
                  h('thead', null, h('tr', null, ['访问器', '类型', '远端隧道', '本地监听', '操作'].map(col => h('th', { key: col }, col)))),
                  h('tbody', null, c.visitors.map(v => h('tr', { key: v.name },
                    h('td', { className: 'fd-mono fd-strong' }, v.name),
                    h('td', null, h('span', { className: 'fd-badge fd-badge-purple' }, String(v.type || '').toUpperCase())),
                    h('td', { className: 'fd-mono' }, v.serverName),
                    h('td', { className: 'fd-mono' }, `${v.bindAddr || '127.0.0.1'}:${v.bindPort}`),
                    h('td', null, h('button', {
                      type: 'button',
                      className: 'fd-btn fd-btn-ghost fd-btn-xs',
                      onClick: async () => {
                        try {
                          await apiFetch(`${API}/clients/${encodeURIComponent(c.id)}/visitors/${encodeURIComponent(v.name)}`, { method: 'DELETE' });
                          notify('访问器已删除', 'ok');
                          refreshAll();
                        } catch (err) { notify(err.message, 'err'); }
                      },
                    }, '删除'))))))) : null);
          }));
    }

    // ---------- Backups & Settings Tab ----------
    function BackupsSettingsTab({ store, onRestoreBackup, onOpenViewer, notify }) {
      const [frpVer, setFrpVer] = useState(store.settings.frpVersion || '');
      const [mirror, setMirror] = useState(store.settings.mirror || '');
      const [saving, setSaving] = useState(false);
      const [svcBusy, setSvcBusy] = useState('');

      async function runLocalSvc(endpoint, okMsg, body) {
        setSvcBusy(endpoint);
        try {
          const res = await apiFetch(`${BASE}${endpoint}`, { method: 'POST', ...(body ? { body } : {}) });
          if (endpoint === '/service/bootstrap' && res?.bootstrap) {
            const how = res.bootstrap.method === 'build' ? '本地源码编译' : `Release ${res.bootstrap.version}`;
            notify(`内核安装完成 (${how})`, 'ok');
          } else {
            notify(okMsg, 'ok');
          }
          await refreshAll();
        } catch (err) { notify(err.message, 'err'); }
        finally { setSvcBusy(''); }
      }

      useEffect(() => {
        setFrpVer(store.settings.frpVersion || '');
        setMirror(store.settings.mirror || '');
      }, [store.settings.frpVersion, store.settings.mirror]);

      async function handleImport(ev) {
        const file = ev.target.files && ev.target.files[0];
        ev.target.value = '';
        if (!file) return;
        try {
          const content = await file.text();
          const imported = await apiFetch(`${API}/backups/import`, { method: 'POST', body: { filename: file.name, content } });
          notify(`已导入备份：${imported.name}`, 'ok');
          refreshAll();
        } catch (err) { notify(`导入失败: ${err.message}`, 'err'); }
      }

      async function handlePreview(b) {
        try {
          const d = await apiFetch(`${API}/backups/${encodeURIComponent(b.id)}`);
          onOpenViewer(`备份配置 · ${d.name}`, d.frpsToml || '(无 frps.toml)');
        } catch (err) { notify(err.message, 'err'); }
      }

      async function handleDelete(b) {
        if (!window.confirm(`确认删除本地备份「${b.name}」吗？`)) return;
        try {
          await apiFetch(`${API}/backups/${encodeURIComponent(b.id)}`, { method: 'DELETE' });
          notify('备份已删除', 'ok');
          refreshAll();
        } catch (err) { notify(err.message, 'err'); }
      }

      const meta = store.meta || {};
      const emb = meta.embedded || {};
      const agentTools = meta.agentTools || { enabled: false, registeredCount: 0, available: [] };
      const toolList = agentTools.available && agentTools.available.length ? agentTools.available : [
        { name: 'frpdeck_status', desc: '查询已纳管服务端、实时隧道/客户端与本地备份状态' },
        { name: 'frpdeck_client_control', desc: '启停、热重载内置 frpc 客户端与拉取日志' },
      ];

      return h('div', { className: 'fd-stack' },
        // Agent Tools & Independent Service side-by-side
        h('div', { className: 'fd-grid-2' },
          h('div', { className: 'fd-card' },
            h('div', { className: 'fd-card-head' },
              h('div', { className: 'fd-row' },
                h('span', { className: 'fd-card-icon' }, h(Icon, { name: 'bot', size: 15 })),
                h('div', null,
                  h('strong', null, '对 Agent 开放工具'),
                  h('div', { className: 'fd-muted fd-xs' }, '关闭后不向对话 Agent 注入工具，减轻工具数量与上下文开销'))),
              h(ToggleSwitch, {
                checked: Boolean(agentTools.enabled),
                disabled: store.togglingTools,
                label: '切换对 Agent 开放 FRPDeck 工具',
                onChange: next => setAgentToolsEnabled(next, notify),
              })),
            h('div', { className: 'fd-tool-list' },
              toolList.map(tool => h('div', { key: tool.name, className: 'fd-tool-item' },
                h('div', null,
                  h('div', { className: 'fd-mono fd-xs fd-strong' }, tool.name),
                  h('div', { className: 'fd-muted fd-xs' }, tool.desc)),
                h('span', { className: `fd-badge ${agentTools.enabled ? 'fd-badge-ok' : 'fd-badge-subtle'}` },
                  agentTools.enabled ? '已开放' : '已关闭')))),
            h('div', { className: 'fd-muted fd-xs', style: { marginTop: '10px' } },
              agentTools.enabled
                ? `当前已向 DSH Agent 注册 ${agentTools.registeredCount || toolList.length} 个工具，随时可关闭并立即生效。`
                : '当前为精简模式（0 工具占用），仅通过本页面进行可视化管理与监控。')),

          h('div', { className: 'fd-card' },
            h('div', { className: 'fd-card-head' },
              h('div', { className: 'fd-row' },
                h('span', { className: 'fd-card-icon' }, h(Icon, { name: 'power', size: 15 })),
                h('div', null,
                  h('strong', null, '独立后台服务'),
                  h('div', { className: 'fd-muted fd-xs' }, '脱离 DSH 独立运行，重启 DSH 不中断隧道'))),
              h('span', { className: `fd-badge ${meta.ready ? 'fd-badge-ok' : 'fd-badge-warn'}` },
                h('span', { className: `fd-dot-sm ${meta.ready ? 'is-ok' : 'is-warn'}` }),
                meta.ready ? '在线' : '未运行')),
            h('div', { className: 'fd-kv-list' },
              h('div', { className: 'fd-kv-row' }, h('span', { className: 'fd-muted fd-xs' }, '后台 API'), h('span', { className: 'fd-mono fd-xs' }, meta.targetUrl || 'http://127.0.0.1:17500')),
              h('div', { className: 'fd-kv-row' }, h('span', { className: 'fd-muted fd-xs' }, '本机内核'), h('span', { className: 'fd-mono fd-xs fd-break' }, meta.binaryExists ? meta.binary : `未安装 (${meta.expectedAsset || 'frpdeck'})`)),
              h('div', { className: 'fd-kv-row' }, h('span', { className: 'fd-muted fd-xs' }, 'systemd 常驻'), h('span', { className: 'fd-xs' },
                meta.systemd?.supported
                  ? (meta.systemd.installed
                    ? `${meta.systemd.unitName} · ${meta.systemd.active ? 'active' : (meta.systemd.activeState || 'inactive')}${meta.systemd.enabled ? ' · 开机自启' : ''}`
                    : '未安装')
                  : '不支持')),
              h('div', { className: 'fd-kv-row' }, h('span', { className: 'fd-muted fd-xs' }, '内置离线服务端'), h('span', { className: 'fd-mono fd-xs' }, emb.frpVersion ? `v${emb.frpVersion} (${(emb.frps || []).join(', ')})` : '-')),
              h('div', { className: 'fd-kv-row' }, h('span', { className: 'fd-muted fd-xs' }, '共享数据目录'), h('span', { className: 'fd-mono fd-xs fd-break' }, meta.dataDir || '~/.frpdeck'))),
            meta.isLocalTarget !== false ? h('div', { className: 'fd-actions', style: { marginTop: '12px' } },
              !meta.binaryExists ? [
                meta.systemd?.supported
                  ? h('button', { key: 'boot-sd', type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/bootstrap', '内核已安装并设为开机常驻', { mode: 'auto', installSystemd: true, startAfter: true, mirror: mirror.trim() }) }, svcBusy === '/service/bootstrap' ? '安装中…' : '一键安装内核并常驻')
                  : null,
                h('button', { key: 'boot-run', type: 'button', className: `fd-btn ${meta.systemd?.supported ? '' : 'fd-btn-primary '}fd-btn-xs`, disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/bootstrap', '内核已安装并后台启动', { mode: 'auto', startAfter: true, mirror: mirror.trim() }) }, svcBusy === '/service/bootstrap' ? '安装中…' : '安装内核并后台启动'),
                meta.canLocalBuild
                  ? h('button', { key: 'boot-go', type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/bootstrap', '本地 Go 编译内核完成', { mode: 'build', startAfter: true }) }, '本地 Go 编译')
                  : null,
              ] : [
                !meta.ready ? h('button', { key: 'start', type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/start', '独立后台服务已启动') }, svcBusy === '/service/start' ? '启动中…' : '后台启动服务') : null,
                meta.systemd?.supported && !meta.systemd.installed
                  ? h('button', { key: 'inst', type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/install-systemd', '已安装并启用开机常驻服务 frpdeck.service') }, svcBusy === '/service/install-systemd' ? '安装中…' : '安装开机常驻服务')
                  : null,
                meta.systemd?.installed
                  ? [
                    h('button', { key: 'rs', type: 'button', className: 'fd-btn fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/restart', 'frpdeck.service 已重启') }, '重启常驻'),
                    h('button', { key: 'st', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/stop', 'frpdeck.service 已停止') }, '停止'),
                    h('button', { key: 'un', type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => { if (window.confirm('确认卸载用户级 systemd 常驻服务 frpdeck.service？')) runLocalSvc('/service/uninstall-systemd', '已卸载常驻服务'); } }, '卸载常驻'),
                  ] : null,
                h('button', { key: 'upd', type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', disabled: Boolean(svcBusy), onClick: () => runLocalSvc('/service/bootstrap', '内核已更新', { mode: 'auto', installSystemd: Boolean(meta.systemd?.installed), startAfter: true, mirror: mirror.trim() }) }, svcBusy === '/service/bootstrap' ? '更新中…' : '更新内核'),
              ]) : h('div', { className: 'fd-muted fd-xs', style: { marginTop: '10px' } }, '当前指向远端 FRPDeck 地址，请在目标机器管理其启停。'))),

        // Local encrypted backups
        h('div', { className: 'fd-card' },
          h('div', { className: 'fd-card-head' },
            h('div', null,
              h('strong', null, `本地加密备份快照 (${store.backups.length})`),
              h('div', { className: 'fd-muted fd-xs' }, 'SSH 卸载前自动加密留存，可一键原机恢复或导入到新服务器迁移')),
            h('label', { className: 'fd-btn fd-btn-primary fd-btn-xs' },
              h(Icon, { name: 'upload', size: 12 }),
              '导入备份 (.json / .toml)',
              h('input', { type: 'file', accept: '.json,.toml,.txt', className: 'fd-hidden', onChange: handleImport }))),
          h('div', { className: 'fd-table-wrap' },
            h('table', { className: 'fd-table' },
              h('thead', null, h('tr', null, ['备份名称', '来源主机', '端口 / 账号', '创建时间', '操作'].map(c => h('th', { key: c }, c)))),
              h('tbody', null, store.backups.length ? store.backups.map(b => h('tr', { key: b.id },
                h('td', null, h('strong', null, b.name), h('div', { className: 'fd-muted fd-mono fd-xs' }, b.id)),
                h('td', { className: 'fd-mono' }, b.sourceHost || '-'),
                h('td', { className: 'fd-mono fd-xs' }, b.hubEnabled ? `:${b.bindPort} / Hub:${b.hubPort} · ${b.userCount}账号` : `:${b.bindPort}${b.allowPorts ? ` · ${b.allowPorts}` : ''} (frps.toml)`),
                h('td', { className: 'fd-mono fd-xs fd-muted' }, formatTime(b.createdAt)),
                h('td', null, h('div', { className: 'fd-actions' },
                  h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onRestoreBackup(b) }, '恢复部署'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => handlePreview(b) }, '预览'),
                  h('a', { className: 'fd-btn fd-btn-xs', href: `${API}/backups/${encodeURIComponent(b.id)}/export`, download: true }, '导出'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => handleDelete(b) }, '删除')))))
                : h('tr', null, h('td', { colSpan: 5, className: 'fd-muted fd-center' }, '暂无本地备份。SSH 卸载服务端时默认自动备份，也可点击右上角导入备份文件。')))))),

        // Version & mirror settings
        h('form', {
          className: 'fd-card',
          onSubmit: async e => {
            e.preventDefault();
            setSaving(true);
            try {
              await apiFetch(`${API}/settings`, { method: 'PUT', body: { frpVersion: frpVer.trim(), mirror: mirror.trim() } });
              notify('全局设置已保存', 'ok');
              refreshAll();
            } catch (err) { notify(err.message, 'err'); }
            finally { setSaving(false); }
          },
        },
          h('div', { className: 'fd-card-head' },
            h('strong', null, '默认 FRP 版本与镜像源'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: saving }, saving ? '保存中…' : '保存设置')),
          h('div', { className: 'fd-grid-2' },
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, '默认 FRP 版本（留空优先使用内置版本）'),
              h('input', { className: 'fd-input', placeholder: emb.frpVersion ? `内置 v${emb.frpVersion}` : '如 0.72.1', value: frpVer, onChange: e => setFrpVer(e.target.value) })),
            h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, 'GitHub 镜像前缀（仅下载其他版本时生效）'),
              h('input', { className: 'fd-input', placeholder: '如：https://gh-proxy.com/', value: mirror, onChange: e => setMirror(e.target.value) })))));
    }

    // ---------- STCP Rescue Channel Tab ----------
    function formatRemaining(sec) {
      if (sec === null || sec === undefined) return '手动关闭';
      if (sec <= 0) return '即将自动关闭';
      const mins = Math.ceil(sec / 60);
      if (mins < 60) return `剩余 ${mins} 分钟自动关闭`;
      const hrs = Math.floor(mins / 60);
      const rem = mins % 60;
      return `剩余 ${hrs}h ${rem}m 自动关闭`;
    }

    function RescueTab({ store, onOpenProfileModal, onOpenImportModal, onOpenViewer, notify }) {
      const rescue = store.rescue;
      const meta = store.meta || {};
      const profiles = rescue?.profiles || [];
      const activeSessions = rescue?.activeSessions || [];
      const shard = rescue?.shardChannel || meta.rescueShard || {};
      const syncMeta = rescue?.syncMeta || {};
      const [busyId, setBusyId] = useState('');
      const [syncBusy, setSyncBusy] = useState(false);
      const [syncConflict, setSyncConflict] = useState(false);
      const [nowMs, setNowMs] = useState(() => Date.now());

      useEffect(() => {
        if (!rescue) refreshRescue();
      }, []);

      useEffect(() => {
        if (activeSessions.length === 0) return undefined;
        const timer = setInterval(() => {
          const cur = Date.now();
          setNowMs(cur);
          if (activeSessions.some(s => s.expiresAt && Date.parse(s.expiresAt) <= cur)) {
            refreshRescue();
          }
        }, 15000);
        return () => clearInterval(timer);
      }, [activeSessions.length, activeSessions.map(s => s.expiresAt || '').join(',')]);

      async function handleSync(mode) {
        setSyncBusy(true);
        try {
          const res = await apiFetch(`${BASE}/rescue/sync`, { method: 'POST', body: { mode } });
          setSyncConflict(false);
          shared.rescue = res;
          emitStore();
          const labelMap = {
            push: '已加密推送到 GitHub 私有仓库',
            'force-push': '已强制加密推送至云端',
            pull: '已从云端拉取解密',
            'force-pull': '已用云端密文覆盖本地',
            merge: '已完成双向智能合并并加密推送',
            'up-to-date': '云端与本地已是最新一致',
            noop: '云端尚无应急通道分片记录',
          };
          notify(labelMap[res?.sync?.direction] || '应急通道同步完成', 'ok');
        } catch (err) {
          if (err.code === 'AUTH_GITHUB_CONFLICT') setSyncConflict(true);
          notify(err.message, 'err');
        } finally {
          setSyncBusy(false);
        }
      }

      async function handleStart(p) {
        if (!meta.ready) {
          notify('请先启动本机独立 frpdeck 后台服务，再一键拉起临时 STCP 访问器', 'err');
          return;
        }
        setBusyId(`start:${p.id}`);
        try {
          const res = await apiFetch(`${BASE}/rescue/profiles/${encodeURIComponent(p.id)}/start`, {
            method: 'POST',
            body: {},
          });
          await refreshRescue();
          const sess = res?.session;
          if (sess?.sshCommand) {
            notify(
              sess.sshBanner
                ? `应急通道已就绪 (127.0.0.1:${sess.bindPort} · ${sess.sshBanner})`
                : `临时 STCP 访问器已启动 (127.0.0.1:${sess.bindPort})`,
              'ok',
            );
          }
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusyId('');
        }
      }

      async function handleStop(p) {
        setBusyId(`stop:${p.id}`);
        try {
          await apiFetch(`${BASE}/rescue/profiles/${encodeURIComponent(p.id)}/stop`, { method: 'POST' });
          await refreshRescue();
          notify(`已关闭「${p.name}」的临时 STCP 访问器并清理本地密钥缓存`, 'ok');
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusyId('');
        }
      }

      async function handleDelete(p) {
        if (!window.confirm(`确认删除应急通道「${p.name}」？若已开启云端同步，也会同步移除云端记录。`)) return;
        setBusyId(`del:${p.id}`);
        try {
          const res = await apiFetch(`${BASE}/rescue/profiles/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
          await refreshRescue();
          notify(
            res?.sync?.attempted && res?.sync?.ok
              ? `已删除「${p.name}」并同步云端`
              : `已删除「${p.name}」`,
            'ok',
          );
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusyId('');
        }
      }

      async function handleExportToml(p) {
        const ok = window.confirm(
          `安全提醒：导出的离线 frpc.toml 包含明文 auth.token 与 secretKey，仅用于无 DSH 环境的极端离线救火，保存后请务必设为 0600 并在用完后删除。\n\n确认导出「${p.name}」的离线 Visitor 配置？`,
        );
        if (!ok) return;
        setBusyId(`exp:${p.id}`);
        try {
          const res = await apiFetch(`${BASE}/rescue/profiles/${encodeURIComponent(p.id)}/export-toml`, {
            method: 'POST',
            body: { confirmExport: true },
          });
          const guide = [
            res.toml,
            '# ---- 使用方式（在外部救火机上）----',
            '# 1) 将上方内容保存为 rescue-visitor.toml 并执行 chmod 600 rescue-visitor.toml',
            '# 2) 运行: frpc -c rescue-visitor.toml',
            `# 3) 另开终端执行: ${res.sshCommand}`,
          ].join('\n');
          onOpenViewer(`离线应急 Visitor 配置 · ${p.name}`, guide);
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusyId('');
        }
      }

      return h('div', { className: 'fd-stack' },
        // Encrypted cloud shard banner
        h('div', { className: `fd-alert ${shard.ready ? 'fd-alert-ok' : 'fd-alert-warn'}`, style: { marginBottom: 0 } },
          h('div', { className: 'fd-toolbar' },
            h('div', { style: { minWidth: 0 } },
              h('div', { className: 'fd-row' },
                h(Icon, { name: 'shield', size: 15 }),
                h('strong', null, shard.ready
                  ? `已接入 wgq-auth 加密云分片 (${shard.filePath || 'dsh-frp-rescue.enc.json'})`
                  : '尚未接入 wgq-auth GitHub 私有仓库加密同步（当前仅本地 AES-256-GCM 加密保存）'),
                shard.ready ? h('span', { className: 'fd-badge fd-badge-ok' }, 'Private 私库强加密') : null),
              h('div', { className: 'fd-muted fd-xs', style: { marginTop: '4px' } },
                shard.ready
                  ? `${shard.repoUrl || ''} (${shard.branch || 'main'}) · 本地 rev ${rescue?.localRevision ?? 0}${syncMeta.lastSyncAt ? ` · 最近同步：${formatTime(syncMeta.lastSyncAt)}` : ' · 尚未同步'}`
                  : '请先在侧边栏「凭据中心 (@wgq/dsh-auth)」完成 GitHub 私有仓库配置，即可跨设备加密同步应急通道密钥，避免把备用钥匙锁在故障机里。'),
              syncMeta.lastSyncError ? h('div', { className: 'fd-mono fd-xs', style: { marginTop: '4px' } }, `上次同步异常：${syncMeta.lastSyncError}`) : null),
            h('div', { className: 'fd-actions' },
              shard.ready ? [
                h('button', { key: 'sync', type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('sync') },
                  h(Icon, { name: 'refresh', size: 12, className: syncBusy ? 'fd-spin' : '' }),
                  syncBusy ? '同步中…' : '双向同步'),
                h('button', { key: 'pull', type: 'button', className: 'fd-btn fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('pull') }, '拉取云端'),
                h('button', { key: 'push', type: 'button', className: 'fd-btn fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('push') }, '推送云端'),
              ] : null))),

        syncConflict ? h('div', { className: 'fd-alert fd-alert-err', style: { marginBottom: 0 } },
          h('div', { className: 'fd-toolbar' },
            h('span', null, h('strong', null, '检测到云端应急通道分片并发更新（SHA 冲突）：'), '推荐执行双向智能合并。'),
            h('div', { className: 'fd-actions' },
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('sync') }, '智能合并'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('force-pull') }, '云端覆盖本地'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', disabled: syncBusy, onClick: () => handleSync('force-push') }, '本地覆盖云端')))) : null,

        // Active sessions highlight
        activeSessions.length > 0 ? h('div', { className: 'fd-card' },
          h('div', { className: 'fd-card-head' },
            h('div', { className: 'fd-row' },
              h('span', { className: 'fd-dot is-ok is-pulse' }),
              h('strong', null, `正在运行的临时 STCP 应急访问 (${activeSessions.length})`)),
            h('span', { className: 'fd-badge fd-badge-ok' }, '用完自动销毁密钥')),
          h('div', { className: 'fd-stack', style: { gap: '10px' } },
            activeSessions.map(s => h('div', { key: s.profileId, className: 'fd-subcard' },
              h('div', { className: 'fd-toolbar' },
                h('div', { className: 'fd-row' },
                  h('strong', null, s.profileName),
                  h('span', { className: 'fd-badge fd-badge-info fd-mono' }, `${s.bindAddr}:${s.bindPort}`),
                  h('span', { className: `fd-badge ${s.sshBanner ? 'fd-badge-ok' : (s.portListening ? 'fd-badge-info' : 'fd-badge-warn')}` },
                    s.sshBanner ? `SSH 已响应` : (s.portListening ? '本地端口已监听' : '连接建立中')),
                  h('span', { className: 'fd-badge fd-badge-subtle' }, formatRemaining(
                    s.expiresAt ? Math.max(0, Math.round((Date.parse(s.expiresAt) - nowMs) / 1000)) : s.remainingSeconds,
                  ))),
                h('div', { className: 'fd-actions' },
                  h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => copyText(s.sshCommand, notify) },
                    h(Icon, { name: 'copy', size: 12 }), '复制 SSH 命令'),
                  h('button', {
                    type: 'button',
                    className: 'fd-btn fd-btn-danger fd-btn-xs',
                    disabled: busyId === `stop:${s.profileId}`,
                    onClick: () => handleStop({ id: s.profileId, name: s.profileName }),
                  }, h(Icon, { name: 'stop', size: 11 }), busyId === `stop:${s.profileId}` ? '关闭中…' : '立即关闭'))),
              h('div', { className: 'fd-mono fd-xs', style: { marginTop: '8px', wordBreak: 'break-all' } }, s.sshCommand),
              s.sshBanner ? h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '4px' } }, `Banner: ${s.sshBanner}`) : null)))) : null,

        // Action toolbar
        h('div', { className: 'fd-toolbar' },
          h('span', { className: 'fd-muted fd-xs' }, '明文密钥仅在 Host 侧加密存储与注入，永不返回浏览器或暴露给 Agent'),
          h('div', { className: 'fd-actions' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: onOpenImportModal }, h(Icon, { name: 'upload', size: 12 }), '导入 frpc.toml / 客户端'),
            h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => onOpenProfileModal(null) }, h(Icon, { name: 'plus', size: 12 }), '新增应急通道'))),

        // Profiles list
        profiles.length === 0
          ? h('div', { className: 'fd-empty' },
            h('div', { className: 'fd-empty-icon' }, h(Icon, { name: 'shield', size: 22 })),
            h('div', { className: 'fd-strong' }, '还没有登记 STCP 应急通道'),
            h('div', { className: 'fd-muted fd-xs', style: { marginTop: '4px' } }, '可点击上方「导入 frpc.toml / 客户端」直接把本机 /etc/frpc/frpc.toml 中的 STCP 通道加密同步到 wgq-auth，或在其他电脑点击「双向同步」拉取。'))
          : profiles.map(p => {
            const active = p.activeSession;
            return h('div', { key: p.id, className: 'fd-card' },
              h('div', { className: 'fd-card-head' },
                h('div', { style: { minWidth: 0 } },
                  h('div', { className: 'fd-row' },
                    h('span', { className: `fd-dot ${active ? 'is-ok is-pulse' : 'is-subtle'}` }),
                    h('strong', { style: { fontSize: '14px' } }, p.name),
                    h('span', { className: 'fd-badge fd-badge-purple fd-mono' }, `STCP · ${p.serverName}`),
                    p.tlsEnable ? h('span', { className: 'fd-badge fd-badge-info' }, 'TLS') : null,
                    active ? h('span', { className: 'fd-badge fd-badge-ok fd-mono' }, `运行中 :${active.bindPort}`) : null),
                  h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '4px' } },
                    `中继 ${p.serverAddr}:${p.serverPort} → 目标 ${p.sshUser}@${p.targetHostname || p.serverName}:${p.sshPort} · 默认本地端口 :${p.defaultBindPort || '自动'} · ${p.ttlMinutes > 0 ? `${p.ttlMinutes}分钟自动关闭` : '手动关闭'}`),
                  h('div', { className: 'fd-row', style: { marginTop: '6px' } },
                    p.hasSecretKey ? h('span', { className: 'fd-badge fd-badge-subtle fd-mono' }, `secretKey: ${p.secretKeyHint}`) : null,
                    p.hasAuthToken ? h('span', { className: 'fd-badge fd-badge-subtle fd-mono' }, `token: ${p.authTokenHint}`) : null,
                    p.note ? h('span', { className: 'fd-muted fd-xs' }, p.note) : null)),
                h('div', { className: 'fd-actions' },
                  active
                    ? [
                      h('button', { key: 'cp', type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => copyText(active.sshCommand, notify) }, h(Icon, { name: 'copy', size: 12 }), '复制 SSH'),
                      h('button', { key: 'st', type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', disabled: busyId === `stop:${p.id}`, onClick: () => handleStop(p) }, h(Icon, { name: 'stop', size: 11 }), busyId === `stop:${p.id}` ? '关闭中…' : '关闭'),
                    ]
                    : h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: busyId === `start:${p.id}`, onClick: () => handleStart(p) }, h(Icon, { name: 'play', size: 11 }), busyId === `start:${p.id}` ? '开启中…' : '一键开启应急访问'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: busyId === `exp:${p.id}`, onClick: () => handleExportToml(p) }, '离线 TOML'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => onOpenProfileModal(p) }, '编辑'),
                  h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', disabled: busyId === `del:${p.id}`, onClick: () => handleDelete(p) }, '删除'))));
          }),

        h('div', { className: 'fd-subcard fd-xs fd-muted' },
          h('strong', null, '故障域提示：'),
          '被控端（主力机）的 STCP 入口请保持由系统级 systemd（如 /etc/frpc/frpc.toml 或 deploy-local --mode system）独立常驻，不要挂在用户态 DSH 上；在外部救火机上再通过本页按需一键启动临时 STCP Visitor，用完自动关闭销毁。'));
    }

    // ---------- Main Plugin Detail Console (plugins.bundle.config) ----------
    function FrpdeckBundleConsole() {
      const store = useSharedStore();
      const [mainTab, setMainTab] = useState('nodes');
      const [selectedNodeId, setSelectedNodeId] = useState(null);
      const [deployPrefill, setDeployPrefill] = useState(null);
      const [toast, setToast] = useState(null);
      const [modal, setModal] = useState(null);
      const [bootstrapping, setBootstrapping] = useState(false);

      async function handleBootstrap(opts) {
        setBootstrapping(true);
        try {
          const res = await apiFetch(`${BASE}/service/bootstrap`, { method: 'POST', body: opts });
          const how = res?.bootstrap?.method === 'build' ? '本地编译' : `Release ${res?.bootstrap?.version || ''}`;
          notify(`已安装本机内核 (${how}) 并启动独立后台服务`, 'ok');
          await refreshAll();
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBootstrapping(false);
        }
      }

      const notify = useCallback((msg, kind = 'info') => {
        const id = Date.now() + Math.random();
        setToast({ id, msg, kind });
        setTimeout(() => setToast(cur => (cur && cur.id === id ? null : cur)), 3800);
      }, []);

      useEffect(() => {
        if (!store.meta && !store.loading) refreshAll();
      }, []);

      const selectedNode = store.nodes.find(n => n.id === selectedNodeId) || null;
      const meta = store.meta;
      const agentTools = meta?.agentTools || { enabled: false, registeredCount: 0, available: [] };
      const runningClients = store.clients.filter(c => c.builtin?.running).length;
      const loggedInNodes = store.nodes.filter(n => !n.hubEnabled || n.hubLoggedIn).length;
      const totalProxies = store.clients.reduce((acc, c) => acc + (c.proxies ? c.proxies.length : 0), 0);
      const rescueProfilesCount = (store.rescue?.profiles || []).length;
      const rescueActiveCount = (store.rescue?.activeSessions || []).length;

      function openHubLogin(prefill = {}) { setModal({ type: 'hub-login', prefill }); }
      function openSSHReg(prefill = {}) { setModal({ type: 'ssh-reg', prefill }); }
      function openSSHUninstall(prefill = {}) { setModal({ type: 'ssh-uninstall', prefill }); }
      function openCreateClient(nodeId = '') { setModal({ type: 'create-client', nodeId }); }
      function openViewer(title, text) { setModal({ type: 'viewer', title, text }); }
      function jumpToRestore(backup, extra = {}) {
        setDeployPrefill({
          deployMode: 'restore',
          backupId: backup.id,
          host: extra.host !== undefined ? extra.host : (backup.sourceHost || ''),
          sshPort: extra.sshPort || 22,
          sshUser: extra.sshUser || 'root',
        });
        setMainTab('deploy');
      }

      return h('div', { className: 'fd-root' },
        h('style', null, CSS),

        toast ? h('div', { className: `fd-toast fd-toast-${toast.kind}`, role: 'status' },
          h('span', { className: `fd-dot-sm ${toast.kind === 'ok' ? 'is-ok' : (toast.kind === 'err' ? 'is-err' : 'is-info')}` }),
          h('span', null, toast.msg)) : null,

        // Compact 4-card Operational Overview Strip
        h('div', { className: 'fd-hero-grid' },
          h('div', { className: 'fd-hero-card fd-hero-clickable', onClick: () => setMainTab('backups') },
            h('div', { className: 'fd-hero-top' },
              h('span', { className: 'fd-hero-label' }, '独立后台服务'),
              h('span', { className: `fd-dot ${meta?.ready ? 'is-ok is-pulse' : (meta ? 'is-warn' : 'is-subtle')}` })),
            h('div', { className: 'fd-hero-val' }, meta?.ready ? '在线常驻' : (meta ? '未运行' : '检测中…')),
            h('div', { className: 'fd-hero-sub fd-mono' },
              meta?.systemd?.active ? `:${meta.port || 17500} · systemd` : (meta?.targetUrl ? `:${meta.port || 17500}` : '127.0.0.1:17500'))),

          h('div', { className: 'fd-hero-card fd-hero-clickable', onClick: () => setMainTab('nodes') },
            h('div', { className: 'fd-hero-top' },
              h('span', { className: 'fd-hero-label' }, '服务端节点'),
              h('span', { className: 'fd-hero-ic' }, h(Icon, { name: 'server', size: 14 }))),
            h('div', { className: 'fd-hero-val fd-mono' }, String(store.nodes.length)),
            h('div', { className: 'fd-hero-sub' }, `${loggedInNodes} 个已接入 · ${store.backups.length} 份备份`)),

          h('div', { className: 'fd-hero-card fd-hero-clickable', onClick: () => setMainTab('clients') },
            h('div', { className: 'fd-hero-top' },
              h('span', { className: 'fd-hero-label' }, '客户端穿透'),
              h('span', { className: 'fd-hero-ic' }, h(Icon, { name: 'tunnel', size: 14 }))),
            h('div', { className: 'fd-hero-val fd-mono' }, `${runningClients} / ${store.clients.length}`),
            h('div', { className: 'fd-hero-sub' }, `共 ${totalProxies} 条穿透规则`)),

          h('div', { className: `fd-hero-card fd-hero-tools${agentTools.enabled ? ' is-active' : ''}` },
            h('div', { className: 'fd-hero-top' },
              h('span', { className: 'fd-hero-label' }, 'Agent 工具开放'),
              h(ToggleSwitch, {
                checked: Boolean(agentTools.enabled),
                disabled: store.togglingTools,
                label: '对 Agent 开放 FRPDeck 工具',
                onChange: next => setAgentToolsEnabled(next, notify),
              })),
            h('div', { className: 'fd-hero-val' }, agentTools.enabled ? `已开放 (${agentTools.registeredCount || 2})` : '已关闭'),
            h('div', { className: 'fd-hero-sub' }, agentTools.enabled ? '对话可调用状态与控制工具' : '0 占用 · 轻量纯工作台'))),

        store.error ? h('div', { className: 'fd-alert fd-alert-err' },
          h('div', { className: 'fd-row fd-between' },
            h('span', null, h('strong', null, '连接插件桥接失败：'), store.error),
            h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: refreshAll }, '重试'))) : null,

        meta && !meta.ready ? h('div', { className: 'fd-alert fd-alert-warn' },
          !meta.binaryExists && meta.isLocalTarget !== false
            ? h('div', null,
              h('div', null,
                h('strong', null, '本机尚未安装 frpdeck 内核：'),
                `新机器首次安装插件后不会擅自后台常驻或阻塞 DSH 启动。点击下方按钮可自动获取 ${meta.expectedAsset || 'frpdeck'}（SHA256 校验${meta.canLocalBuild ? '，无 Release 时自动回退本地 Go 编译' : ''}）到 `,
                h('code', { className: 'fd-mono' }, meta.managedBinaryPath || '~/.frpdeck/bin/frpdeck'),
                ' 并拉起独立后台服务。'),
              h('div', { className: 'fd-actions', style: { marginTop: '9px' } },
                meta.systemd?.supported ? h('button', {
                  type: 'button',
                  className: 'fd-btn fd-btn-primary fd-btn-xs',
                  disabled: bootstrapping,
                  onClick: () => handleBootstrap({ mode: 'auto', installSystemd: true, startAfter: true }),
                }, bootstrapping ? '正在安装内核…' : '一键安装内核并设为开机常驻 (systemd)') : null,
                h('button', {
                  type: 'button',
                  className: `fd-btn ${meta.systemd?.supported ? '' : 'fd-btn-primary '}fd-btn-xs`,
                  disabled: bootstrapping,
                  onClick: () => handleBootstrap({ mode: 'auto', startAfter: true }),
                }, bootstrapping ? '正在安装内核…' : '一键安装内核并后台启动'),
                meta.canLocalBuild ? h('button', {
                  type: 'button',
                  className: 'fd-btn fd-btn-xs',
                  disabled: bootstrapping,
                  onClick: () => handleBootstrap({ mode: 'build', startAfter: true }),
                }, '本地 Go 编译内核') : null,
                h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', disabled: bootstrapping, onClick: refreshAll }, '重新检测')))
            : h('div', null,
              h('div', null, h('strong', null, '本机独立 frpdeck 后台服务当前未运行：'), `DSH 插件采用零启动开销直连模式（目标 ${meta.targetUrl || 'http://127.0.0.1:17500'}），不会随 DSH 自动拉起或关闭后台服务。`),
              h('div', { className: 'fd-actions', style: { marginTop: '8px' } },
                meta.isLocalTarget !== false ? h('button', {
                  type: 'button',
                  className: 'fd-btn fd-btn-primary fd-btn-xs',
                  onClick: async () => {
                    try { await apiFetch(`${BASE}/service/start`, { method: 'POST' }); notify('独立后台服务已启动', 'ok'); await refreshAll(); }
                    catch (err) { notify(err.message, 'err'); }
                  },
                }, '后台启动独立服务（脱离 DSH 运行）') : null,
                meta.isLocalTarget !== false && meta.systemd?.supported && !meta.systemd.installed ? h('button', {
                  type: 'button',
                  className: 'fd-btn fd-btn-xs',
                  onClick: async () => {
                    try { await apiFetch(`${BASE}/service/install-systemd`, { method: 'POST' }); notify('已安装开机常驻服务 frpdeck.service', 'ok'); await refreshAll(); }
                    catch (err) { notify(err.message, 'err'); }
                  },
                }, '安装为开机后台服务 (systemd --user)') : null,
                h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: refreshAll }, '重新检测')))) : null,

        // Segmented Pill Navigation Bar
        h('div', { className: 'fd-topbar' },
          h('div', { className: 'fd-seg-tabs', role: 'tablist' },
            [
              { id: 'nodes', icon: 'server', label: '服务端节点', count: store.nodes.length },
              { id: 'deploy', icon: 'rocket', label: '部署 / 恢复', count: null },
              { id: 'clients', icon: 'tunnel', label: '客户端穿透', count: store.clients.length },
              { id: 'rescue', icon: 'shield', label: '应急通道', count: rescueActiveCount > 0 ? `${rescueActiveCount}开` : rescueProfilesCount },
              { id: 'backups', icon: 'sliders', label: '备份与设置', count: store.backups.length },
            ].map(t => h('button', {
              key: t.id,
              type: 'button',
              role: 'tab',
              'aria-selected': mainTab === t.id,
              className: `fd-seg-tab${mainTab === t.id ? ' is-active' : ''}`,
              onClick: () => setMainTab(t.id),
            },
            h(Icon, { name: t.icon, size: 14 }),
            h('span', null, t.label),
            t.count !== null ? h('span', { className: 'fd-pill' }, t.count) : null))),
          h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: store.loading, onClick: refreshAll },
            h(Icon, { name: 'refresh', size: 13, className: store.loading ? 'fd-spin' : '' }),
            store.loading ? '刷新中…' : '刷新')),

        mainTab === 'nodes' ? h('div', { className: 'fd-stack' },
          h('div', { className: 'fd-toolbar' },
            h('div', { className: 'fd-actions' },
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => openHubLogin() }, h(Icon, { name: 'key', size: 12 }), '账密登录远程服务端'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => openSSHReg() }, 'SSH 注册账号'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => setMainTab('deploy') }, h(Icon, { name: 'plus', size: 12 }), '部署 / 恢复服务端')),
            h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', onClick: () => openSSHUninstall() }, h(Icon, { name: 'trash', size: 12 }), 'SSH 卸载回收')),

          store.nodes.length === 0
            ? h('div', { className: 'fd-empty' },
              h('div', { className: 'fd-empty-icon' }, h(Icon, { name: 'server', size: 22 })),
              h('div', { className: 'fd-strong' }, '还没有接入任何 FRP 服务端节点'),
              h('div', { className: 'fd-muted fd-xs', style: { marginTop: '4px' } }, '切换到「部署 / 恢复」使用内置服务端一键 SSH 部署，或直接用已有账号密码登录接入。'))
            : h('div', { className: 'fd-node-grid' }, store.nodes.map(n => {
              const badge = nodeRoleBadge(n);
              const isSelected = selectedNodeId === n.id;
              return h('div', {
                key: n.id,
                className: `fd-card fd-node-card${isSelected ? ' is-selected' : ''}`,
                onClick: () => setSelectedNodeId(n.id),
              },
                h('div', { className: 'fd-card-head', style: { marginBottom: '12px' } },
                  h('div', { style: { minWidth: 0 } },
                    h('div', { className: 'fd-row', style: { gap: '7px' } },
                      h('span', { className: `fd-dot-sm is-${badge.dot}` }),
                      h('strong', { className: 'fd-node-title' }, n.name)),
                    h('div', { className: 'fd-muted fd-mono fd-xs', style: { marginTop: '3px' } }, `${n.host}:${n.bindPort}`)),
                  h('span', { className: `fd-badge ${badge.cls}` }, badge.text)),
                h('div', { className: 'fd-node-meta' },
                  h('div', null,
                    h('span', { className: 'fd-muted fd-xs' }, n.hubEnabled ? 'Hub 管理口' : 'Dashboard'),
                    h('div', { className: 'fd-mono fd-xs fd-strong' }, `:${n.hubEnabled ? (n.hubPort || 7500) : n.dashboardPort}`)),
                  h('div', { style: { minWidth: 0 } },
                    h('span', { className: 'fd-muted fd-xs' }, (() => {
                      const p = parseAllowPorts(n.allowPorts);
                      return p.unrestricted ? '允许端口' : `允许端口 (${p.totalPorts})`;
                    })()),
                    h(AllowPortsPreview, { raw: n.allowPorts, maxChips: 2 }))),
                h('div', { className: 'fd-node-foot', onClick: e => e.stopPropagation() },
                  h('div', { className: 'fd-actions' },
                    n.hubEnabled && !n.hubLoggedIn
                      ? [
                        h('button', { key: 'reg', type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => openSSHReg(n) }, 'SSH 注册'),
                        h('button', { key: 'log', type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => openHubLogin(n) }, '账密登录'),
                      ]
                      : h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', onClick: () => setSelectedNodeId(n.id) }, isSelected ? '已展开' : '进入管理'),
                    !n.local ? h('button', { type: 'button', className: 'fd-btn fd-btn-ghost fd-btn-xs', onClick: () => openSSHUninstall(n) }, 'SSH 卸载') : null),
                  h('button', {
                    type: 'button',
                    className: 'fd-btn fd-btn-ghost fd-btn-xs',
                    onClick: async () => {
                      if (!window.confirm('仅移除本机节点记录（不会卸载远程服务器）。确认？')) return;
                      try {
                        await apiFetch(`${API}/nodes/${encodeURIComponent(n.id)}`, { method: 'DELETE' });
                        if (selectedNodeId === n.id) setSelectedNodeId(null);
                        notify('节点记录已移除', 'ok');
                        refreshAll();
                      } catch (err) { notify(err.message, 'err'); }
                    },
                  }, '移除')));
            })),

          selectedNode ? h(NodeDetailPanel, {
            node: selectedNode,
            meta: store.meta,
            portNotes: store.portNotes,
            onClose: () => setSelectedNodeId(null),
            onRefreshNodes: refreshAll,
            onOpenHubLogin: openHubLogin,
            onOpenSSHReg: openSSHReg,
            onOpenSSHUninstall: openSSHUninstall,
            onOpenCreateClient: openCreateClient,
            notify,
          }) : null) : null,

        mainTab === 'deploy' ? h(DeployTab, {
          store,
          initialPrefill: deployPrefill,
          onConsumePrefill: () => setDeployPrefill(null),
          onOpenHubLogin: openHubLogin,
          onOpenSSHReg: openSSHReg,
          onOpenSSHUninstall: openSSHUninstall,
          onOpenViewer: openViewer,
          onGotoNode: id => { setSelectedNodeId(id); setMainTab('nodes'); },
          notify,
        }) : null,

        mainTab === 'clients' ? h(ClientsTab, {
          store,
          onOpenCreateClient: openCreateClient,
          onOpenAddProxy: cid => setModal({ type: 'add-proxy', clientId: cid }),
          onOpenAddVisitor: cid => setModal({ type: 'add-visitor', clientId: cid }),
          onOpenLocalDeploy: client => setModal({ type: 'local-deploy', client }),
          onOpenViewer: openViewer,
          notify,
        }) : null,

        mainTab === 'rescue' ? h(RescueTab, {
          store,
          onOpenProfileModal: profile => setModal({ type: 'rescue-profile', profile }),
          onOpenImportModal: () => setModal({ type: 'rescue-import' }),
          onOpenViewer: openViewer,
          notify,
        }) : null,

        mainTab === 'backups' ? h(BackupsSettingsTab, {
          store,
          onRestoreBackup: b => jumpToRestore(b),
          onOpenViewer: openViewer,
          notify,
        }) : null,

        // ---------- Modals ----------
        modal?.type === 'hub-login' ? h(HubLoginModal, {
          prefill: modal.prefill || {},
          authHub: meta?.authHub || null,
          onRefreshAuth: refreshAll,
          onClose: () => setModal(null),
          onSuccess: async res => {
            setModal(null);
            notify(`已登录 ${res.node.name} (${res.user.username} · ${res.user.role})`, 'ok');
            await refreshAll();
            setSelectedNodeId(res.node.id);
            setMainTab('nodes');
          },
          notify,
        }) : null,

        modal?.type === 'ssh-reg' ? h(SSHRegisterModal, {
          prefill: modal.prefill || {},
          authHub: meta?.authHub || null,
          onRefreshAuth: refreshAll,
          onClose: () => setModal(null),
          onSuccess: async res => {
            setModal(null);
            notify(res.loggedIn ? `已通过 SSH 注册并登录 ${res.user.username} (${res.user.role})` : (res.loginWarning || `账号 ${res.user.username} 注册成功`), 'ok');
            await refreshAll();
            if (res.node?.id) { setSelectedNodeId(res.node.id); setMainTab('nodes'); }
          },
          notify,
        }) : null,

        modal?.type === 'ssh-uninstall' ? h(SSHUninstallModal, {
          prefill: modal.prefill || {},
          authHub: meta?.authHub || null,
          onRefreshAuth: refreshAll,
          onClose: () => setModal(null),
          onDone: async (uninstHost) => {
            if (modal.prefill?.id && selectedNodeId === modal.prefill.id) setSelectedNodeId(null);
            await refreshAll();
            notify(`远程服务器 ${uninstHost} 卸载回收完成`, 'ok');
          },
          onRestoreAfterUninstall: async (backupId, uninstHost, sshMeta) => {
            setModal(null);
            await refreshAll();
            jumpToRestore({ id: backupId, sourceHost: uninstHost }, { host: uninstHost, sshPort: sshMeta.sshPort, sshUser: sshMeta.sshUser });
          },
          notify,
        }) : null,

        modal?.type === 'create-client' ? h(CreateClientModal, {
          nodes: store.nodes,
          initialNodeId: modal.nodeId || '',
          onClose: () => setModal(null),
          onSuccess: async () => {
            setModal(null);
            notify('客户端创建成功', 'ok');
            await refreshAll();
            setMainTab('clients');
          },
          notify,
        }) : null,

        modal?.type === 'add-proxy' ? h(AddProxyModal, {
          clientId: modal.clientId,
          onClose: () => setModal(null),
          onSuccess: async () => { setModal(null); notify('隧道已添加', 'ok'); refreshAll(); },
          notify,
        }) : null,

        modal?.type === 'add-visitor' ? h(AddVisitorModal, {
          clientId: modal.clientId,
          onClose: () => setModal(null),
          onSuccess: async () => { setModal(null); notify('访问器已添加', 'ok'); refreshAll(); },
          notify,
        }) : null,

        modal?.type === 'local-deploy' ? h(LocalClientDeployModal, {
          client: modal.client,
          onClose: () => setModal(null),
          onDone: () => { setModal(null); refreshAll(); },
          notify,
        }) : null,

        modal?.type === 'rescue-profile' ? h(RescueProfileModal, {
          profile: modal.profile || null,
          localHostname: store.rescue?.localHostname || '',
          localUser: store.rescue?.localUser || 'root',
          onClose: () => setModal(null),
          onSaved: async res => {
            setModal(null);
            await refreshRescue();
            const synced = res?.sync?.attempted && res?.sync?.ok;
            notify(synced ? '应急通道已保存并加密同步到 wgq-auth' : '应急通道已加密保存至本机', 'ok');
          },
          notify,
        }) : null,

        modal?.type === 'rescue-import' ? h(RescueImportModal, {
          clients: store.clients || [],
          localHostname: store.rescue?.localHostname || '',
          localUser: store.rescue?.localUser || 'root',
          onClose: () => setModal(null),
          onImported: async res => {
            setModal(null);
            await refreshRescue();
            const n = (res?.imported || []).length;
            const synced = res?.sync?.attempted && res?.sync?.ok;
            notify(synced ? `已导入 ${n} 条 STCP 应急通道并同步云端` : `已加密导入 ${n} 条 STCP 应急通道`, 'ok');
          },
          notify,
        }) : null,

        modal?.type === 'viewer' ? h(Modal, { title: modal.title, wide: true, onClose: () => setModal(null) },
          h(TerminalBox, { title: modal.title, text: modal.text, tall: true, onCopy: txt => copyText(txt, notify) })) : null);
    }

    // ---------- Modal Components ----------
    function HubLoginModal({ prefill, authHub, onRefreshAuth, onClose, onSuccess, notify }) {
      const [accountProfileId, setAccountProfileId] = useState('');
      const [host, setHost] = useState(prefill.host || '');
      const [hubPort, setHubPort] = useState(String(prefill.hubPort || 7500));
      const [name, setName] = useState(prefill.name || '');
      const [certFp, setCertFp] = useState(prefill.hubCertFingerprint || prefill.certFingerprint || '');
      const [username, setUsername] = useState('');
      const [password, setPassword] = useState('');
      const [busy, setBusy] = useState(false);

      const selectedAccount = authHub?.unlocked
        ? (authHub.accounts || []).find(a => a.id === accountProfileId) || null
        : null;
      const accountSuppliesEndpoint = Boolean(selectedAccount && selectedAccount.endpoint);
      const lockedToNode = Boolean(prefill.id || prefill.nodeId);

      async function submit(e) {
        e.preventDefault();
        setBusy(true);
        try {
          const body = selectedAccount
            ? {
                accountProfileId: selectedAccount.id,
                nodeId: prefill.id || prefill.nodeId || '',
                host: lockedToNode ? host.trim() : (accountSuppliesEndpoint ? '' : host.trim()),
                hubPort: lockedToNode ? (Number(hubPort) || 7500) : (accountSuppliesEndpoint ? 0 : (Number(hubPort) || 7500)),
                name: name.trim(),
                certFingerprint: certFp.trim(),
              }
            : {
                nodeId: prefill.id || prefill.nodeId || '',
                host: host.trim(),
                hubPort: Number(hubPort) || 7500,
                name: name.trim(),
                certFingerprint: certFp.trim(),
                username: username.trim(),
                password,
              };
          const res = await apiFetch(`${API}/hub/login`, {
            method: 'POST',
            body,
          });
          onSuccess(res);
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: '账号密码登录远程服务端', subtitle: '使用已注册的 Hub 账号接入并自动获取个人 FRPC 凭据', onClose },
        h('form', { onSubmit: submit },
          h(AuthHubAccountPicker, { authHub, value: accountProfileId, onChange: setAccountProfileId, onRefresh: onRefreshAuth }),
          h('div', { className: 'fd-grid-2' },
            !(selectedAccount && !lockedToNode && accountSuppliesEndpoint)
              ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务器 IP / 域名 *'), h('input', { className: 'fd-input', required: true, value: host, onChange: e => setHost(e.target.value) }))
              : null,
            !(selectedAccount && !lockedToNode && accountSuppliesEndpoint)
              ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'Hub 管理端口'), h('input', { className: 'fd-input', type: 'number', value: hubPort, onChange: e => setHubPort(e.target.value) }))
              : null,
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '节点备注名（可选）'), h('input', { className: 'fd-input', placeholder: selectedAccount ? `留空使用「${selectedAccount.name}」` : '', value: name, onChange: e => setName(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'TLS 指纹（可选，留空首次自动信任）'), h('input', { className: 'fd-input fd-mono', value: certFp, onChange: e => setCertFp(e.target.value) })),
            !selectedAccount ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '用户名 *'), h('input', { className: 'fd-input', required: true, value: username, onChange: e => setUsername(e.target.value) })) : null,
            !selectedAccount ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '密码 *'), h('input', { className: 'fd-input', type: 'password', required: true, value: password, onChange: e => setPassword(e.target.value) })) : null),
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '登录中…' : (selectedAccount ? '使用所选凭据登录' : '登录并接入')))));
    }

    function SSHRegisterModal({ prefill, authHub, onRefreshAuth, onClose, onSuccess, notify }) {
      const [sshProfileId, setSshProfileId] = useState(prefill.sshProfileId || '');
      const [host, setHost] = useState(prefill.host || '');
      const [sshPort, setSshPort] = useState(String(prefill.sshPort || 22));
      const [sshUser, setSshUser] = useState(prefill.sshUser || 'root');
      const [sshPassword, setSshPassword] = useState('');
      const [sudoPassword, setSudoPassword] = useState('');
      const [sshKey, setSshKey] = useState('');
      const [sshKeyPass, setSshKeyPass] = useState('');
      const [sshInsecure, setSshInsecure] = useState(false);
      const [role, setRole] = useState(prefill.hubLoggedIn ? 'user' : 'admin');
      const [username, setUsername] = useState('');
      const [password, setPassword] = useState('');
      const [confirm, setConfirm] = useState('');
      const [busy, setBusy] = useState(false);

      const selectedAuthSsh = authHub?.unlocked
        ? (authHub.sshHosts || []).find(s => s.id === sshProfileId) || null
        : null;

      async function submit(e) {
        e.preventDefault();
        if (password !== confirm) { notify('两次输入的密码不一致', 'err'); return; }
        setBusy(true);
        try {
          const body = {
            nodeId: prefill.id || prefill.nodeId || '',
            name: prefill.name || (selectedAuthSsh ? selectedAuthSsh.name : ''),
            ...(selectedAuthSsh
              ? {
                  sshProfileId: selectedAuthSsh.id,
                  sudoPassword,
                }
              : {
                  host: host.trim(),
                  sshPort: Number(sshPort) || 22,
                  sshUser: sshUser.trim() || 'root',
                  sshPassword,
                  sudoPassword,
                  sshKey: sshKey.trim(),
                  sshKeyPass,
                  sshInsecure,
                }),
            role,
            username: username.trim(),
            password,
          };
          const res = await apiFetch(`${API}/hub/register`, {
            method: 'POST',
            body,
          });
          onSuccess(res);
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: '通过 SSH 注册远程服务端账号', subtitle: '支持创建管理员（可运维配置）或普通用户（仅穿透）', wide: true, onClose },
        h('form', { onSubmit: submit },
          h(AuthHubSshPicker, { authHub, value: sshProfileId, onChange: setSshProfileId, onRefresh: onRefreshAuth }),
          h('div', { className: 'fd-grid-2' },
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务器 IP / 域名 *'), h('input', { className: 'fd-input', required: true, value: host, onChange: e => setHost(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 端口'), h('input', { className: 'fd-input', type: 'number', value: sshPort, onChange: e => setSshPort(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 用户名'), h('input', { className: 'fd-input', value: sshUser, onChange: e => setSshUser(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 密码（或下方选私钥）'), h('input', { className: 'fd-input', type: 'password', value: sshPassword, onChange: e => setSshPassword(e.target.value) })) : null,
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, selectedAuthSsh ? 'Sudo 密码覆盖（可选）' : 'Sudo 密码（可选）'), h('input', { className: 'fd-input', type: 'password', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '账号角色 *'),
              h('select', { className: 'fd-select', value: role, onChange: e => setRole(e.target.value) },
                h('option', { value: 'admin' }, '管理员（可配置/运维服务器与管理账号）'),
                h('option', { value: 'user' }, '普通用户（仅接入 FRPC 与查看自身隧道）'))),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '新用户名 *'), h('input', { className: 'fd-input', required: true, minLength: 2, value: username, onChange: e => setUsername(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '新密码（至少 6 位）*'), h('input', { className: 'fd-input', type: 'password', required: true, minLength: 6, autoComplete: 'new-password', value: password, onChange: e => setPassword(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '确认密码 *'), h('input', { className: 'fd-input', type: 'password', required: true, minLength: 6, autoComplete: 'new-password', value: confirm, onChange: e => setConfirm(e.target.value) }))),
          !selectedAuthSsh ? h(SshKeyField, { value: sshKey, passphrase: sshKeyPass, onChangeKey: setSshKey, onChangePass: setSshKeyPass }) : null,
          !selectedAuthSsh ? h('label', { className: 'fd-check', style: { marginTop: '8px' } }, h('input', { type: 'checkbox', checked: sshInsecure, onChange: e => setSshInsecure(e.target.checked) }), '跳过 SSH 主机密钥校验') : null,
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '注册中…' : '通过 SSH 注册并登录'))));
    }

    function SSHUninstallModal({ prefill, authHub, onRefreshAuth, onClose, onDone, onRestoreAfterUninstall, notify }) {
      const [sshProfileId, setSshProfileId] = useState(prefill.sshProfileId || '');
      const [host, setHost] = useState(prefill.host || '');
      const [sshPort, setSshPort] = useState(String(prefill.sshPort || 22));
      const [sshUser, setSshUser] = useState(prefill.sshUser || 'root');
      const [sshPassword, setSshPassword] = useState('');
      const [sudoPassword, setSudoPassword] = useState('');
      const [serviceName, setServiceName] = useState(prefill.serviceName || '');
      const [sshKey, setSshKey] = useState('');
      const [sshKeyPass, setSshKeyPass] = useState('');
      const [sshInsecure, setSshInsecure] = useState(false);
      const [autoBackup, setAutoBackup] = useState(true);
      const [backupName, setBackupName] = useState('');
      const [busy, setBusy] = useState(false);
      const [status, setStatus] = useState('');
      const [log, setLog] = useState('');
      const [result, setResult] = useState(null);
      const stopRef = useRef(null);

      useEffect(() => () => { if (stopRef.current) stopRef.current(); }, []);

      const selectedAuthSsh = authHub?.unlocked
        ? (authHub.sshHosts || []).find(s => s.id === sshProfileId) || null
        : null;
      const effectiveHost = selectedAuthSsh ? selectedAuthSsh.host : host.trim();
      const effectivePort = selectedAuthSsh ? (selectedAuthSsh.port || 22) : (Number(sshPort) || 22);
      const effectiveUser = selectedAuthSsh ? (selectedAuthSsh.user || 'root') : (sshUser.trim() || 'root');

      async function submit(e) {
        e.preventDefault();
        const targetLabel = selectedAuthSsh ? `${selectedAuthSsh.name} (${selectedAuthSsh.host})` : effectiveHost;
        const msg = autoBackup
          ? `确认通过 SSH 卸载回收 ${targetLabel} 上的 frps 与 frpdeck-hub？卸载前将自动加密备份配置与账号到本机。`
          : `确认不备份直接删除 ${targetLabel} 上的 frps 与 frpdeck-hub？`;
        if (!window.confirm(msg)) return;
        setBusy(true);
        setStatus('running');
        setLog('');
        setResult(null);
        try {
          const { jobId } = await apiFetch(`${API}/deploy/uninstall`, {
            method: 'POST',
            body: {
              nodeId: prefill.id || prefill.nodeId || '',
              ...(selectedAuthSsh
                ? {
                    sshProfileId: selectedAuthSsh.id,
                    sudoPassword,
                  }
                : {
                    host: host.trim(),
                    sshPort: Number(sshPort) || 22,
                    sshUser: sshUser.trim() || 'root',
                    sshPassword,
                    sudoPassword,
                    sshKey: sshKey.trim(),
                    sshKeyPass,
                    sshInsecure,
                  }),
              serviceName: serviceName.trim(),
              skipBackup: !autoBackup,
              backupName: backupName.trim(),
              async: true,
            },
          });
          stopRef.current = streamJob(
            jobId,
            (text, replace) => setLog(prev => (replace ? text : prev + text)),
            d => {
              setBusy(false);
              if (d.status === 'success') {
                setStatus('success');
                setResult(d.result || {});
                onDone(effectiveHost, d.result || {}, { sshPort: effectivePort, sshUser: effectiveUser });
              } else {
                setStatus('failed');
                setLog(prev => `${prev}\n[ERROR] ${d.error || '未知错误'}\n`);
                notify(`卸载失败: ${d.error || ''}`, 'err');
              }
            },
          );
        } catch (err) {
          setBusy(false);
          setStatus('failed');
          notify(err.message, 'err');
        }
      }

      return h(Modal, { title: 'SSH 卸载回收远程 FRPS', subtitle: '卸载前默认自动加密备份原配置、账号与 TLS 证书到本机', wide: true, onClose },
        h('div', { className: 'fd-alert fd-alert-warn' },
          '卸载回收必须显式提供 SSH 认证信息（或从已解锁的凭据中心选择主机）。卸载后可在原机或新服务器一键恢复。'),
        h('form', { onSubmit: submit },
          h(AuthHubSshPicker, { authHub, value: sshProfileId, onChange: setSshProfileId, onRefresh: onRefreshAuth }),
          h('div', { className: 'fd-grid-2' },
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标服务器 IP / 域名 *'), h('input', { className: 'fd-input', required: true, value: host, onChange: e => setHost(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 端口'), h('input', { className: 'fd-input', type: 'number', value: sshPort, onChange: e => setSshPort(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 用户名'), h('input', { className: 'fd-input', value: sshUser, onChange: e => setSshUser(e.target.value) })) : null,
            !selectedAuthSsh ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'SSH 密码（或下方选私钥）'), h('input', { className: 'fd-input', type: 'password', value: sshPassword, onChange: e => setSshPassword(e.target.value) })) : null,
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, selectedAuthSsh ? 'Sudo 密码覆盖（可选）' : 'Sudo 密码（可选）'), h('input', { className: 'fd-input', type: 'password', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务名覆盖（留空自动识别）'), h('input', { className: 'fd-input', value: serviceName, onChange: e => setServiceName(e.target.value) }))),
          !selectedAuthSsh ? h(SshKeyField, { value: sshKey, passphrase: sshKeyPass, onChangeKey: setSshKey, onChangePass: setSshKeyPass }) : null,
          h('div', { className: 'fd-row', style: { marginTop: '8px' } },
            !selectedAuthSsh ? h('label', { className: 'fd-check' }, h('input', { type: 'checkbox', checked: sshInsecure, onChange: e => setSshInsecure(e.target.checked) }), '跳过主机密钥校验') : null,
            h('label', { className: 'fd-check' }, h('input', { type: 'checkbox', checked: autoBackup, onChange: e => setAutoBackup(e.target.checked) }), '卸载前自动加密备份原配置与账号到本机（推荐）')),
          autoBackup ? h('label', { className: 'fd-field', style: { marginTop: '8px' } },
            h('span', { className: 'fd-label' }, '备份备注名（可选）'),
            h('input', { className: 'fd-input', placeholder: '留空自动按 IP 与时间命名', value: backupName, onChange: e => setBackupName(e.target.value) })) : null,
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '关闭'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-danger', disabled: busy }, busy ? '卸载中…' : '确认通过 SSH 彻底卸载回收'))),
        status ? h('div', { style: { marginTop: '12px' } },
          h(TerminalBox, { title: '卸载执行日志', text: log || '执行中…', onCopy: txt => copyText(txt, notify) }),
          result?.backupId ? h('div', { className: 'fd-alert fd-alert-ok', style: { marginTop: '10px', marginBottom: 0 } },
            h('div', null, h('strong', null, `已加密备份：${result.backupName || result.backupId}`), ` (${result.backupId})`),
            h('div', { className: 'fd-actions', style: { marginTop: '8px' } },
              h('button', {
                type: 'button',
                className: 'fd-btn fd-btn-primary fd-btn-xs',
                onClick: () => onRestoreAfterUninstall(result.backupId, effectiveHost, { sshPort: effectivePort, sshUser: effectiveUser }),
              }, '恢复部署到原机 / 新服务器'),
              h('a', { className: 'fd-btn fd-btn-xs', href: `${API}/backups/${encodeURIComponent(result.backupId)}/export`, download: true }, h(Icon, { name: 'download', size: 12 }), '下载备份 (.json)'))) : null) : null);
    }

    function CreateClientModal({ nodes, initialNodeId, onClose, onSuccess, notify }) {
      const firstNode = nodes.find(n => n.id === initialNodeId) || null;
      const [name, setName] = useState('');
      const [nodeId, setNodeId] = useState(initialNodeId || '');
      const [serverAddr, setServerAddr] = useState(firstNode ? firstNode.host : '');
      const [serverPort, setServerPort] = useState(String(firstNode ? firstNode.bindPort : 7000));
      const [token, setToken] = useState('');
      const [tlsEnable, setTlsEnable] = useState(Boolean(firstNode?.tlsOnly));
      const [autoStart, setAutoStart] = useState(false);
      const [busy, setBusy] = useState(false);

      function onPickNode(id) {
        setNodeId(id);
        const n = nodes.find(x => x.id === id);
        if (n) {
          setServerAddr(n.host);
          setServerPort(String(n.bindPort));
          setTlsEnable(Boolean(n.tlsOnly));
        }
      }

      async function submit(e) {
        e.preventDefault();
        setBusy(true);
        try {
          await apiFetch(`${API}/clients`, {
            method: 'POST',
            body: {
              name: name.trim(),
              nodeId,
              serverAddr: serverAddr.trim(),
              serverPort: Number(serverPort) || 7000,
              token: token.trim(),
              tlsEnable,
              autoStart,
              proxies: [],
            },
          });
          onSuccess();
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: '新建客户端配置', subtitle: '关联服务端节点后自动带入连接地址与个人 FRPC 凭证', onClose },
        h('form', { onSubmit: submit },
          h('div', { className: 'fd-grid-2' },
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '客户端名称 *'), h('input', { className: 'fd-input', required: true, placeholder: '如：home-nas', value: name, onChange: e => setName(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '关联服务端节点'),
              h('select', { className: 'fd-select', value: nodeId, onChange: e => onPickNode(e.target.value) },
                h('option', { value: '' }, '（手动填写服务端信息）'),
                nodes.map(n => h('option', { key: n.id, value: n.id }, `${n.name} (${n.host}:${n.bindPort}${n.hubEnabled && n.hubLoggedIn ? ` · ${n.hubUsername}` : ''})`)))),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务端地址'), h('input', { className: 'fd-input', value: serverAddr, onChange: e => setServerAddr(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务端端口'), h('input', { className: 'fd-input', type: 'number', value: serverPort, onChange: e => setServerPort(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '认证 Token（选节点可留空）'), h('input', { className: 'fd-input', value: token, onChange: e => setToken(e.target.value) }))),
          h('div', { className: 'fd-row', style: { marginTop: '10px' } },
            h('label', { className: 'fd-check' }, h('input', { type: 'checkbox', checked: tlsEnable, onChange: e => setTlsEnable(e.target.checked) }), '启用 TLS'),
            h('label', { className: 'fd-check' }, h('input', { type: 'checkbox', checked: autoStart, onChange: e => setAutoStart(e.target.checked) }), '启动时自动运行')),
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '创建中…' : '创建'))));
    }

    function AddProxyModal({ clientId, onClose, onSuccess, notify }) {
      const [name, setName] = useState('');
      const [type, setType] = useState('tcp');
      const [localIp, setLocalIp] = useState('127.0.0.1');
      const [localPort, setLocalPort] = useState('22');
      const [remotePort, setRemotePort] = useState('18082');
      const [domains, setDomains] = useState('');
      const [subdomain, setSubdomain] = useState('');
      const [secretKey, setSecretKey] = useState('');
      const [busy, setBusy] = useState(false);

      function applyTpl(t) {
        if (t === 'ssh') { setName('ssh-dev'); setType('tcp'); setLocalPort('22'); setRemotePort('18082'); }
        else if (t === 'web') { setName('web-dev'); setType('tcp'); setLocalPort('3000'); setRemotePort('18083'); }
        else if (t === 'http') { setName('http-app'); setType('http'); setLocalPort('8080'); setDomains('app.example.com'); }
        else if (t === 'stcp') { setName('secret-ssh'); setType('stcp'); setLocalPort('22'); setSecretKey('change-me'); }
      }

      async function submit(e) {
        e.preventDefault();
        setBusy(true);
        try {
          await apiFetch(`${API}/clients/${encodeURIComponent(clientId)}/proxies`, {
            method: 'POST',
            body: {
              name: name.trim(),
              type,
              localIp: localIp.trim() || '127.0.0.1',
              localPort: Number(localPort),
              remotePort: Number(remotePort) || 0,
              customDomains: domains.split(',').map(s => s.trim()).filter(Boolean),
              subdomain: subdomain.trim(),
              secretKey: secretKey.trim(),
            },
          });
          onSuccess();
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: '添加穿透隧道规则', subtitle: '可选上方快捷模板一键填充常用参数', onClose },
        h('div', { className: 'fd-actions', style: { marginBottom: '12px' } },
          h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => applyTpl('ssh') }, 'SSH 模板'),
          h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => applyTpl('web') }, 'Web 端口模板'),
          h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => applyTpl('http') }, 'HTTP 域名模板'),
          h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => applyTpl('stcp') }, 'STCP 加密模板')),
        h('form', { onSubmit: submit },
          h('div', { className: 'fd-grid-2' },
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '隧道名称 *'), h('input', { className: 'fd-input', required: true, value: name, onChange: e => setName(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '协议类型'),
              h('select', { className: 'fd-select', value: type, onChange: e => setType(e.target.value) },
                ['tcp', 'udp', 'http', 'https', 'stcp', 'xtcp', 'sudp'].map(x => h('option', { key: x, value: x }, x.toUpperCase())))),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本地目标 IP'), h('input', { className: 'fd-input', value: localIp, onChange: e => setLocalIp(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本地端口 *'), h('input', { className: 'fd-input', type: 'number', required: true, value: localPort, onChange: e => setLocalPort(e.target.value) })),
            (type === 'tcp' || type === 'udp') ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '远端暴露端口 *'), h('input', { className: 'fd-input', type: 'number', required: true, value: remotePort, onChange: e => setRemotePort(e.target.value) })) : null,
            (type === 'http' || type === 'https') ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '自定义域名（逗号分隔）'), h('input', { className: 'fd-input', value: domains, onChange: e => setDomains(e.target.value) })) : null,
            (type === 'http' || type === 'https') ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '子域名 (subdomain)'), h('input', { className: 'fd-input', value: subdomain, onChange: e => setSubdomain(e.target.value) })) : null,
            (type === 'stcp' || type === 'xtcp' || type === 'sudp') ? h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '访问密钥 (secretKey)'), h('input', { className: 'fd-input', value: secretKey, onChange: e => setSecretKey(e.target.value) })) : null),
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '添加中…' : '添加隧道'))));
    }

    function AddVisitorModal({ clientId, onClose, onSuccess, notify }) {
      const [name, setName] = useState('');
      const [type, setType] = useState('stcp');
      const [serverName, setServerName] = useState('');
      const [secretKey, setSecretKey] = useState('');
      const [bindAddr, setBindAddr] = useState('127.0.0.1');
      const [bindPort, setBindPort] = useState('6000');
      const [busy, setBusy] = useState(false);

      async function submit(e) {
        e.preventDefault();
        setBusy(true);
        try {
          await apiFetch(`${API}/clients/${encodeURIComponent(clientId)}/visitors`, {
            method: 'POST',
            body: { name: name.trim(), type, serverName: serverName.trim(), secretKey: secretKey.trim(), bindAddr: bindAddr.trim() || '127.0.0.1', bindPort: Number(bindPort) },
          });
          onSuccess();
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: '添加 STCP / XTCP 访问器 (Visitor)', onClose },
        h('form', { onSubmit: submit },
          h('div', { className: 'fd-grid-2' },
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '访问器名称 *'), h('input', { className: 'fd-input', required: true, value: name, onChange: e => setName(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '类型'),
              h('select', { className: 'fd-select', value: type, onChange: e => setType(e.target.value) },
                ['stcp', 'xtcp', 'sudp'].map(x => h('option', { key: x, value: x }, x.toUpperCase())))),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标隧道名 (serverName) *'), h('input', { className: 'fd-input', required: true, value: serverName, onChange: e => setServerName(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '访问密钥'), h('input', { className: 'fd-input', value: secretKey, onChange: e => setSecretKey(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本地监听地址'), h('input', { className: 'fd-input', value: bindAddr, onChange: e => setBindAddr(e.target.value) })),
            h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本地监听端口 *'), h('input', { className: 'fd-input', type: 'number', required: true, value: bindPort, onChange: e => setBindPort(e.target.value) }))),
          h('div', { className: 'fd-modal-foot' },
            h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
            h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '添加中…' : '添加'))));
    }

    function LocalClientDeployModal({ client, onClose, onDone, notify }) {
      const ls = client.localService || {};
      const [mode, setMode] = useState('user');
      const [serviceName, setServiceName] = useState('');
      const [sudoPassword, setSudoPassword] = useState('');
      const [busy, setBusy] = useState(false);

      async function deploy(e) {
        e.preventDefault();
        setBusy(true);
        try {
          const res = await apiFetch(`${API}/clients/${encodeURIComponent(client.id)}/deploy-local`, {
            method: 'POST',
            body: { mode, serviceName: serviceName.trim(), sudoPassword },
          });
          notify(`本机部署成功: ${res.serviceName}.service (${res.activeState})`, 'ok');
          onDone();
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      async function act(action) {
        if (action === 'uninstall' && !window.confirm('确认卸载本机 systemd 客户端服务？')) return;
        setBusy(true);
        try {
          await apiFetch(`${API}/clients/${encodeURIComponent(client.id)}/local/${action}`, {
            method: 'POST',
            body: { sudoPassword },
          });
          notify(`本机服务 ${action} 完成`, 'ok');
          onDone();
        } catch (err) { notify(err.message, 'err'); }
        finally { setBusy(false); }
      }

      return h(Modal, { title: `本机 systemd 服务 · ${client.name}`, subtitle: '开机自启、完全独立于 DSH 运行', onClose },
        ls.installed
          ? h('div', null,
            h('div', { className: 'fd-alert fd-alert-ok' }, `已安装：${ls.serviceName}.service（模式：${ls.mode}，状态：${ls.activeState}）`),
            ls.mode === 'system' ? h('label', { className: 'fd-field' },
              h('span', { className: 'fd-label' }, 'Sudo 密码（非免密时填写）'),
              h('input', { className: 'fd-input', type: 'password', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) })) : null,
            h('div', { className: 'fd-actions', style: { marginTop: '12px' } },
              h('button', { type: 'button', className: 'fd-btn fd-btn-primary fd-btn-xs', disabled: busy, onClick: () => act('sync') }, '同步配置并重启'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: busy, onClick: () => act('restart') }, '重启'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: busy, onClick: () => act('start') }, '启动'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', disabled: busy, onClick: () => act('stop') }, '停止'),
              h('button', { type: 'button', className: 'fd-btn fd-btn-danger fd-btn-xs', disabled: busy, onClick: () => act('uninstall') }, '卸载'),
              h('a', { className: 'fd-btn fd-btn-xs', href: `${API}/clients/${encodeURIComponent(client.id)}/install.sh`, download: true }, '下载 install-frpc.sh')))
          : h('form', { onSubmit: deploy },
            h('div', { className: 'fd-grid-2' },
              h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '安装模式'),
                h('select', { className: 'fd-select', value: mode, onChange: e => setMode(e.target.value) },
                  h('option', { value: 'user' }, '用户级 systemd (--user，免 root)'),
                  h('option', { value: 'system' }, '系统级 systemd (需 sudo)'))),
              h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '服务名（可选）'),
                h('input', { className: 'fd-input', placeholder: `frpc-${client.name}`, value: serviceName, onChange: e => setServiceName(e.target.value) }))),
            mode === 'system' ? h('label', { className: 'fd-field', style: { marginTop: '8px' } }, h('span', { className: 'fd-label' }, 'Sudo 密码'),
              h('input', { className: 'fd-input', type: 'password', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) })) : null,
            h('div', { className: 'fd-modal-foot' },
              h('a', { className: 'fd-btn', href: `${API}/clients/${encodeURIComponent(client.id)}/install.sh`, download: true }, '下载跨机 install-frpc.sh'),
              h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '部署中…' : '一键部署本机服务'))));
    }

    function RescueProfileModal({ profile, localHostname, localUser, onClose, onSaved, notify }) {
      const isEdit = Boolean(profile?.id);
      const [name, setName] = useState(profile?.name || '');
      const [targetHostname, setTargetHostname] = useState(profile?.targetHostname || (isEdit ? '' : localHostname));
      const [sshUser, setSshUser] = useState(profile?.sshUser || (isEdit ? 'root' : localUser));
      const [sshPort, setSshPort] = useState(String(profile?.sshPort || 22));
      const [serverAddr, setServerAddr] = useState(profile?.serverAddr || '');
      const [serverPort, setServerPort] = useState(String(profile?.serverPort || 7000));
      const [serverName, setServerName] = useState(profile?.serverName || 'wgq-ssh');
      const [authToken, setAuthToken] = useState('');
      const [secretKey, setSecretKey] = useState('');
      const [showSecretKey, setShowSecretKey] = useState(false);
      const [tlsEnable, setTlsEnable] = useState(Boolean(profile?.tlsEnable));
      const [defaultBindPort, setDefaultBindPort] = useState(String(profile?.defaultBindPort ?? 22080));
      const [ttlMinutes, setTtlMinutes] = useState(String(profile?.ttlMinutes ?? 30));
      const [note, setNote] = useState(profile?.note || '');
      const [busy, setBusy] = useState(false);

      async function genKey() {
        try {
          const res = await apiFetch(`${BASE}/rescue/generate-key`, { method: 'POST' });
          if (res?.secretKey) {
            setSecretKey(res.secretKey);
            setShowSecretKey(true);
            notify('已生成高强度 STCP 密钥，可点右侧「复制」配置到目标机 frpc.toml', 'ok');
          }
        } catch (err) {
          notify(err.message, 'err');
        }
      }

      async function submit(e) {
        e.preventDefault();
        setBusy(true);
        try {
          const body = {
            name: name.trim(),
            targetHostname: targetHostname.trim(),
            sshUser: sshUser.trim() || 'root',
            sshPort: Number(sshPort) || 22,
            serverAddr: serverAddr.trim(),
            serverPort: Number(serverPort) || 7000,
            serverName: serverName.trim(),
            tlsEnable,
            defaultBindPort: defaultBindPort === '' ? 0 : Number(defaultBindPort),
            ttlMinutes: Number(ttlMinutes),
            note: note.trim(),
          };
          if (authToken.trim()) body.authToken = authToken.trim();
          if (secretKey.trim()) body.secretKey = secretKey.trim();

          const res = isEdit
            ? await apiFetch(`${BASE}/rescue/profiles/${encodeURIComponent(profile.id)}`, { method: 'PATCH', body })
            : await apiFetch(`${BASE}/rescue/profiles`, { method: 'POST', body });
          onSaved(res);
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusy(false);
        }
      }

      return h(Modal, {
        title: isEdit ? `编辑应急通道 · ${profile.name}` : '新增 STCP 应急通道',
        subtitle: '保存后本地 AES-256-GCM 封装并自动推送到 wgq-auth 私有仓库分片',
        wide: true,
        onClose,
      },
      h('form', { onSubmit: submit },
        h('div', { className: 'fd-grid-2' },
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '通道名称'), h('input', { className: 'fd-input', placeholder: '如：主力机 B860M SSH 应急口', value: name, onChange: e => setName(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标主机标识 (HostKeyAlias)'), h('input', { className: 'fd-input fd-mono', placeholder: 'wuguoqiang-B860M', value: targetHostname, onChange: e => setTargetHostname(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标 SSH 用户名'), h('input', { className: 'fd-input fd-mono', value: sshUser, onChange: e => setSshUser(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标 SSH 端口'), h('input', { className: 'fd-input fd-mono', type: 'number', value: sshPort, onChange: e => setSshPort(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'FRP 服务端地址 *'), h('input', { className: 'fd-input fd-mono', required: true, placeholder: '203.0.113.10', value: serverAddr, onChange: e => setServerAddr(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'FRP 服务端端口'), h('input', { className: 'fd-input fd-mono', type: 'number', value: serverPort, onChange: e => setServerPort(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, 'STCP 隧道名 (serverName) *'), h('input', { className: 'fd-input fd-mono', required: true, placeholder: 'wgq-ssh', value: serverName, onChange: e => setServerName(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, isEdit && profile.hasAuthToken ? `frps auth.token（已存 ${profile.authTokenHint}，留空不变）` : 'frps auth.token'), h('input', { className: 'fd-input fd-mono', type: 'password', autoComplete: 'off', placeholder: isEdit && profile.hasAuthToken ? '留空保持原 Token' : '与 frps.toml 中 auth.token 一致', value: authToken, onChange: e => setAuthToken(e.target.value) })),
          h('label', { className: 'fd-field' },
            h('span', { className: 'fd-label' }, isEdit && profile.hasSecretKey ? `STCP secretKey（已存 ${profile.secretKeyHint}，留空不变）` : 'STCP secretKey *'),
            h('div', { className: 'fd-row', style: { flexWrap: 'nowrap' } },
              h('input', { className: 'fd-input fd-mono', type: showSecretKey ? 'text' : 'password', autoComplete: 'off', required: !isEdit, placeholder: isEdit ? '留空保持原密钥' : '粘贴或点击右侧生成', value: secretKey, onChange: e => setSecretKey(e.target.value) }),
              h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: genKey }, '生成'),
              secretKey ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => setShowSecretKey(v => !v) }, showSecretKey ? '隐藏' : '显示') : null,
              secretKey ? h('button', { type: 'button', className: 'fd-btn fd-btn-xs', onClick: () => copyText(secretKey, notify) }, '复制') : null)),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '默认本地监听端口（0 为自动分配）'), h('input', { className: 'fd-input fd-mono', type: 'number', min: 0, max: 65535, value: defaultBindPort, onChange: e => setDefaultBindPort(e.target.value) })),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '开启后自动关闭租期'),
            h('select', { className: 'fd-select', value: ttlMinutes, onChange: e => setTtlMinutes(e.target.value) },
              h('option', { value: '15' }, '15 分钟后自动关闭'),
              h('option', { value: '30' }, '30 分钟后自动关闭（推荐）'),
              h('option', { value: '60' }, '60 分钟后自动关闭'),
              h('option', { value: '180' }, '3 小时后自动关闭'),
              h('option', { value: '0' }, '不自动关闭（仅手动关闭）'))),
          h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '备注'), h('input', { className: 'fd-input', placeholder: '如：EasyTier 断联备用', value: note, onChange: e => setNote(e.target.value) }))),
        h('div', { className: 'fd-row', style: { marginTop: '10px' } },
          h('label', { className: 'fd-check' }, h('input', { type: 'checkbox', checked: tlsEnable, onChange: e => setTlsEnable(e.target.checked) }), '启用 TLS 连接 frps')),
        h('div', { className: 'fd-modal-foot' },
          h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
          h('button', { type: 'submit', className: 'fd-btn fd-btn-primary', disabled: busy }, busy ? '保存中…' : '保存并加密同步'))));
    }

    function RescueImportModal({ clients, localHostname, localUser, onClose, onImported, notify }) {
      const [mode, setMode] = useState('file'); // 'file' | 'paste' | 'client'
      const [filePath, setFilePath] = useState('/etc/frpc/frpc.toml');
      const [sudoPassword, setSudoPassword] = useState('');
      const [tomlText, setTomlText] = useState('');
      const [clientId, setClientId] = useState((clients[0] && clients[0].id) || '');
      const [targetHostname, setTargetHostname] = useState(localHostname || '');
      const [sshUser, setSshUser] = useState(localUser || 'root');
      const [preview, setPreview] = useState(null);
      const [selectedNames, setSelectedNames] = useState([]);
      const [busy, setBusy] = useState(false);

      async function handlePreview() {
        setBusy(true);
        try {
          const body = mode === 'file'
            ? { filePath: filePath.trim(), sudoPassword, targetHostname: targetHostname.trim(), sshUser: sshUser.trim(), dryRun: true }
            : { toml: tomlText, targetHostname: targetHostname.trim(), sshUser: sshUser.trim(), dryRun: true };
          const res = await apiFetch(`${BASE}/rescue/import-toml`, { method: 'POST', body });
          setPreview(res);
          setSelectedNames((res?.candidates || []).map(c => c.serverName));
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusy(false);
        }
      }

      async function handleImport() {
        setBusy(true);
        try {
          let res;
          if (mode === 'client') {
            res = await apiFetch(`${BASE}/rescue/import-client`, {
              method: 'POST',
              body: { clientId, targetHostname: targetHostname.trim(), sshUser: sshUser.trim() },
            });
          } else {
            const body = mode === 'file'
              ? { filePath: filePath.trim(), sudoPassword, targetHostname: targetHostname.trim(), sshUser: sshUser.trim(), selectedNames }
              : { toml: tomlText, targetHostname: targetHostname.trim(), sshUser: sshUser.trim(), selectedNames };
            res = await apiFetch(`${BASE}/rescue/import-toml`, { method: 'POST', body });
          }
          onImported(res);
        } catch (err) {
          notify(err.message, 'err');
        } finally {
          setBusy(false);
        }
      }

      return h(Modal, {
        title: '导入 STCP 应急通道',
        subtitle: 'Host 侧直接读取解析并强加密同步到 wgq-auth，密钥明文不经过浏览器',
        wide: true,
        onClose,
      },
      h('div', { className: 'fd-subtabs', style: { marginBottom: '12px' } },
        h('button', { type: 'button', className: `fd-subtab${mode === 'file' ? ' is-active' : ''}`, onClick: () => { setMode('file'); setPreview(null); setSelectedNames([]); } }, '本机 frpc.toml 文件'),
        h('button', { type: 'button', className: `fd-subtab${mode === 'paste' ? ' is-active' : ''}`, onClick: () => { setMode('paste'); setPreview(null); setSelectedNames([]); } }, '粘贴 frpc.toml 内容'),
        h('button', { type: 'button', className: `fd-subtab${mode === 'client' ? ' is-active' : ''}`, onClick: () => { setMode('client'); setPreview(null); setSelectedNames([]); } }, `已有客户端 (${clients.length})`)),

      h('div', { className: 'fd-grid-2', style: { marginBottom: '10px' } },
        h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标主机标识 (HostKeyAlias)'), h('input', { className: 'fd-input fd-mono', value: targetHostname, onChange: e => setTargetHostname(e.target.value) })),
        h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '目标 SSH 用户名'), h('input', { className: 'fd-input fd-mono', value: sshUser, onChange: e => setSshUser(e.target.value) }))),

      mode === 'file' ? h('div', { className: 'fd-grid-2' },
        h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本机 frpc.toml 路径'), h('input', { className: 'fd-input fd-mono', value: filePath, onChange: e => { setFilePath(e.target.value); setPreview(null); setSelectedNames([]); } })),
        h('label', { className: 'fd-field' }, h('span', { className: 'fd-label' }, '本机 Sudo 密码（若为 root 0600 文件）'), h('input', { className: 'fd-input', type: 'password', autoComplete: 'off', placeholder: '仅通过 stdin 只读提取，不落盘不入日志', value: sudoPassword, onChange: e => setSudoPassword(e.target.value) }))) : null,

      mode === 'paste' ? h('label', { className: 'fd-field' },
        h('span', { className: 'fd-label' }, '粘贴 frpc.toml 原文'),
        h('textarea', { className: 'fd-textarea fd-mono', rows: 6, placeholder: 'serverAddr = "203.0.113.10"\n...', value: tomlText, onChange: e => { setTomlText(e.target.value); setPreview(null); setSelectedNames([]); } })) : null,

      mode === 'client' ? h('label', { className: 'fd-field' },
        h('span', { className: 'fd-label' }, '选择本机 frpdeck 客户端'),
        clients.length === 0
          ? h('div', { className: 'fd-muted fd-xs' }, '当前本机没有已配置的 frpdeck 客户端。')
          : h('select', { className: 'fd-select', value: clientId, onChange: e => setClientId(e.target.value) },
            clients.map(c => h('option', { key: c.id, value: c.id }, `${c.name} (${c.serverAddr}:${c.serverPort} · ${(c.proxies || []).filter(p => p.type === 'stcp').length} 条 STCP)`)))) : null,

      preview ? h('div', { className: 'fd-subcard', style: { marginTop: '12px' } },
        h('div', { className: 'fd-row fd-between', style: { marginBottom: '8px' } },
          h('strong', null, `发现 ${(preview.candidates || []).length} 条 STCP 应急隧道`),
          h('span', { className: 'fd-badge fd-badge-info fd-mono' }, `${preview.serverAddr}:${preview.serverPort}`)),
        h('div', { className: 'fd-stack', style: { gap: '6px' } },
          (preview.candidates || []).map(c => h('label', { key: c.serverName, className: 'fd-check' },
            h('input', {
              type: 'checkbox',
              checked: selectedNames.includes(c.serverName),
              onChange: e => setSelectedNames(prev => (e.target.checked ? [...new Set([...prev, c.serverName])] : prev.filter(x => x !== c.serverName))),
            }),
            h('span', { className: 'fd-mono fd-strong' }, c.serverName),
            h('span', { className: 'fd-muted fd-mono fd-xs' }, `→ ${c.localIP}:${c.localPort} · secretKey ${c.secretKeyHint || '缺失'}`))))) : null,

      h('div', { className: 'fd-modal-foot' },
        h('button', { type: 'button', className: 'fd-btn fd-btn-ghost', onClick: onClose }, '取消'),
        mode !== 'client'
          ? h('button', { type: 'button', className: 'fd-btn', disabled: busy, onClick: handlePreview }, busy ? '扫描中…' : '只读扫描预览')
          : null,
        h('button', {
          type: 'button',
          className: 'fd-btn fd-btn-primary',
          disabled: busy || (mode === 'client' ? !clientId : (preview ? selectedNames.length === 0 : false)),
          onClick: handleImport,
        }, busy ? '导入中…' : '加密导入并同步')));
    }

    // ---------- Plugin Detail Header Slots (badge + actions) ----------
    function FrpdeckDetailBadge({ subject }) {
      const store = useSharedStore();
      useEffect(() => {
        if (subject?.kind === 'bundle' && subject.pkg?.name === PKG_NAME && !store.meta && !store.loading) {
          refreshAll();
        }
      }, [subject]);
      if (!subject || subject.kind !== 'bundle' || subject.pkg?.name !== PKG_NAME) return null;
      const ready = Boolean(store.meta?.ready);
      const toolsOn = Boolean(store.meta?.agentTools?.enabled);
      const text = ready
        ? `后端在线 · ${store.nodes.length} 节点 · ${toolsOn ? `工具(${store.meta?.agentTools?.registeredCount || 2})` : '工具已关'}`
        : (store.meta ? '后台未启动' : '检测中…');
      return h('span', {
        style: {
          display: 'inline-flex',
          alignItems: 'center',
          gap: '6px',
          padding: '2px 9px',
          borderRadius: '999px',
          fontSize: '11.5px',
          fontWeight: 500,
          maxWidth: '100%',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
          border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.22))',
          background: 'var(--dsw-alias-bg-layer-2, rgba(128,128,128,0.12))',
          color: ready ? 'var(--dsw-alias-state-success-primary, #16a34a)' : 'var(--dsw-alias-state-warn-primary, #d97706)',
        },
      },
      h('span', {
        style: {
          width: '6px',
          height: '6px',
          borderRadius: '999px',
          flexShrink: 0,
          background: 'currentColor',
          display: 'inline-block',
        },
      }),
      text);
    }

    function FrpdeckDetailActions({ subject }) {
      const store = useSharedStore();
      if (!subject || subject.kind !== 'bundle' || subject.pkg?.name !== PKG_NAME) return null;
      return h('button', {
        type: 'button',
        disabled: store.loading,
        onClick: refreshAll,
        style: {
          appearance: 'none',
          border: '1px solid var(--dsw-alias-border-l1, rgba(128,128,128,0.28))',
          borderRadius: 'var(--dsw-radius-sm, 8px)',
          background: 'var(--dsw-alias-bg-layer-1, transparent)',
          color: 'var(--dsw-alias-label-primary, inherit)',
          fontFamily: 'inherit',
          fontSize: '12.5px',
          fontWeight: 500,
          height: '30px',
          padding: '0 11px',
          cursor: store.loading ? 'default' : 'pointer',
          opacity: store.loading ? 0.6 : 1,
        },
      }, store.loading ? '刷新中…' : '刷新状态');
    }

    // ---------- Polished Native DSH-Themed CSS ----------
    const CSS = `
.fd-root {
  display: flex;
  flex-direction: column;
  gap: 14px;
  color: var(--dsw-alias-label-primary, #1f2329);
  font-family: inherit;
  font-size: 13px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.fd-hidden { display: none !important; }
.fd-mono { font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace); font-variant-numeric: tabular-nums; }
.fd-muted { color: var(--dsw-alias-label-secondary, #64748b); }
.fd-strong { font-weight: 600; color: var(--dsw-alias-label-primary, inherit); }
.fd-xs { font-size: 12px; }
.fd-center { text-align: center !important; padding: 20px 12px !important; }
.fd-break { word-break: break-all; }
.fd-icon { flex-shrink: 0; display: inline-block; vertical-align: middle; }
.fd-spin { animation: fd-spin 0.9s linear infinite; }
@keyframes fd-spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
@keyframes fd-pulse { 0%, 100% { box-shadow: 0 0 0 0 rgba(34,197,94,.42); } 60% { box-shadow: 0 0 0 5px rgba(34,197,94,0); } }
@keyframes fd-pop { from { opacity: 0; transform: translateY(6px) scale(.985); } to { opacity: 1; transform: translateY(0) scale(1); } }

.fd-stack { display: flex; flex-direction: column; gap: 12px; }
.fd-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.fd-between { justify-content: space-between; }
.fd-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.fd-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }

/* Status dots */
.fd-dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; flex-shrink: 0; }
.fd-dot-sm { width: 6px; height: 6px; border-radius: 999px; display: inline-block; flex-shrink: 0; margin-right: 4px; }
.fd-dot.is-ok, .fd-dot-sm.is-ok { background: var(--dsw-alias-state-success-primary, #16a34a); }
.fd-dot.is-warn, .fd-dot-sm.is-warn { background: var(--dsw-alias-state-warn-primary, #d97706); }
.fd-dot.is-err, .fd-dot-sm.is-err { background: var(--dsw-alias-state-error-primary, #dc2626); }
.fd-dot.is-info, .fd-dot-sm.is-info { background: var(--dsw-alias-brand-primary, #2563eb); }
.fd-dot.is-subtle, .fd-dot-sm.is-subtle { background: var(--dsw-alias-label-tertiary, #94a3b8); }
.fd-dot.is-pulse { animation: fd-pulse 2.2s ease-in-out infinite; }

/* Overview Hero Strip */
.fd-hero-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 780px) { .fd-hero-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; } }
.fd-hero-card {
  border: 1px solid var(--dsw-alias-settings-card-stroke, var(--dsw-alias-border-l1, rgba(128,128,128,.2)));
  border-radius: var(--dsw-radius-md, 12px);
  padding: 12px 14px;
  background: var(--dsw-alias-settings-card-fill, var(--dsw-alias-bg-layer-1, transparent));
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  transition: border-color .16s ease, background .16s ease, transform .16s ease;
}
.fd-hero-clickable { cursor: pointer; }
.fd-hero-clickable:hover {
  border-color: var(--dsw-alias-border-l3, rgba(128,128,128,.4));
  background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2, rgba(128,128,128,.06)));
}
.fd-hero-tools.is-active {
  border-color: rgba(59,130,246,.45);
  border-color: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 45%, transparent);
}
.fd-hero-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-height: 20px; }
.fd-hero-label { font-size: 12px; color: var(--dsw-alias-label-secondary, #64748b); font-weight: 500; }
.fd-hero-ic { color: var(--dsw-alias-label-tertiary, #94a3b8); display: inline-flex; }
.fd-hero-val { font-size: 18px; font-weight: 650; letter-spacing: -0.01em; line-height: 1.25; color: var(--dsw-alias-label-primary, inherit); }
.fd-hero-sub { font-size: 11.5px; color: var(--dsw-alias-label-tertiary, var(--dsw-alias-label-secondary, #64748b)); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Native Toggle Switch */
.fd-switch {
  appearance: none;
  border: 0;
  padding: 2px;
  width: 34px;
  height: 20px;
  border-radius: 999px;
  background: var(--dsw-alias-border-l3, rgba(128,128,128,.35));
  position: relative;
  cursor: pointer;
  transition: background .18s ease, opacity .15s ease;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
}
.fd-switch.is-on { background: var(--dsw-alias-button-primary-fill, var(--dsw-alias-brand-primary, #2563eb)); }
.fd-switch:disabled { opacity: .5; cursor: default; }
.fd-switch-thumb {
  width: 16px;
  height: 16px;
  border-radius: 999px;
  background: #fff;
  box-shadow: 0 1px 3px rgba(0,0,0,.22);
  transform: translateX(0);
  transition: transform .18s cubic-bezier(.4,0,.2,1);
}
.fd-switch.is-on .fd-switch-thumb { transform: translateX(14px); }

/* Segmented Pill Tabs */
.fd-topbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; min-width: 0; }
.fd-seg-tabs {
  display: inline-flex;
  gap: 3px;
  padding: 3px;
  border-radius: var(--dsw-radius-md, 10px);
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.1));
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.14));
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
}
.fd-seg-tabs::-webkit-scrollbar { display: none; }
.fd-seg-tab {
  appearance: none;
  border: 0;
  border-radius: calc(var(--dsw-radius-md, 10px) - 3px);
  background: transparent;
  color: var(--dsw-alias-label-secondary, #64748b);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  flex-shrink: 0;
  transition: background .15s ease, color .15s ease, box-shadow .15s ease;
}
.fd-seg-tab:hover { color: var(--dsw-alias-label-primary, inherit); }
.fd-seg-tab.is-active {
  background: var(--dsw-alias-bg-layer-1, #fff);
  color: var(--dsw-alias-label-primary, inherit);
  font-weight: 600;
  box-shadow: 0 1px 3px rgba(0,0,0,.09), 0 0 0 1px var(--dsw-alias-border-l1, rgba(128,128,128,.16));
}
.fd-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 0 6px;
  min-width: 18px;
  text-align: center;
  border-radius: 999px;
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.14));
  color: var(--dsw-alias-label-secondary, #64748b);
}
.fd-seg-tab.is-active .fd-pill {
  background: rgba(59,130,246,.14);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 14%, transparent);
  color: var(--dsw-alias-brand-primary, #2563eb);
}

/* Subtabs inside Node Detail */
.fd-subtabs {
  display: flex;
  gap: 2px;
  flex-wrap: nowrap;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.18));
  margin: 14px 0 12px;
}
.fd-subtabs::-webkit-scrollbar { display: none; }
.fd-subtab {
  appearance: none;
  border: 0;
  border-bottom: 2px solid transparent;
  margin-bottom: -1px;
  background: transparent;
  color: var(--dsw-alias-label-secondary, #64748b);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 7px 12px;
  cursor: pointer;
  white-space: nowrap;
  flex-shrink: 0;
  transition: color .14s ease, border-color .14s ease;
}
.fd-subtab:hover { color: var(--dsw-alias-label-primary, inherit); }
.fd-subtab.is-active {
  color: var(--dsw-alias-brand-primary, #2563eb);
  border-bottom-color: var(--dsw-alias-brand-primary, #2563eb);
  font-weight: 600;
}

/* Cards */
.fd-card {
  border: 1px solid var(--dsw-alias-settings-card-stroke, var(--dsw-alias-border-l1, rgba(128,128,128,.2)));
  border-radius: var(--dsw-radius-lg, 14px);
  padding: 15px 16px;
  background: var(--dsw-alias-settings-card-fill, var(--dsw-alias-bg-layer-1, transparent));
}
.fd-card h4 { margin: 0 0 10px; font-size: 13.5px; font-weight: 600; }
.fd-card-icon {
  width: 30px;
  height: 30px;
  border-radius: var(--dsw-radius-sm, 8px);
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.1));
  color: var(--dsw-alias-brand-primary, #2563eb);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.fd-subcard {
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.18));
  border-radius: var(--dsw-radius-md, 10px);
  padding: 13px 14px;
  background: var(--dsw-alias-bg-base, transparent);
}
.fd-subcard h4 { margin: 0 0 10px; font-size: 13px; font-weight: 600; }
.fd-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }

/* Node Cards */
.fd-node-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 280px), 1fr)); gap: 12px; }
.fd-node-card {
  cursor: pointer;
  display: flex;
  flex-direction: column;
  min-width: 0;
  transition: border-color .16s ease, box-shadow .16s ease, transform .16s ease;
}
.fd-node-card:hover {
  border-color: var(--dsw-alias-border-l3, rgba(128,128,128,.4));
  transform: translateY(-1px);
  box-shadow: 0 4px 14px rgba(0,0,0,.06);
}
.fd-node-card.is-selected {
  border-color: var(--dsw-alias-brand-primary, #3b82f6);
  box-shadow: 0 0 0 1px rgba(59,130,246,.35);
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 35%, transparent);
}
.fd-node-title { font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.fd-node-meta {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  padding: 9px 10px;
  border-radius: var(--dsw-radius-sm, 8px);
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.07));
}
.fd-node-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.14));
}

/* Node Detail Banner */
.fd-detail-panel { padding: 0; overflow: hidden; }
.fd-detail-panel > *:not(.fd-detail-banner) { margin-left: 16px; margin-right: 16px; }
.fd-detail-panel > *:last-child { margin-bottom: 16px; }
.fd-detail-banner {
  padding: 14px 16px;
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.06));
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.16));
  margin-bottom: 14px;
}

/* Deploy Steps & Offline Banner */
.fd-banner-ok {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 11px 14px;
  border-radius: var(--dsw-radius-md, 10px);
  border: 1px solid rgba(22,163,74,.32);
  border: 1px solid color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 32%, transparent);
  background: rgba(22,163,74,.08);
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 8%, transparent);
}
.fd-banner-icon { color: var(--dsw-alias-state-success-primary, #16a34a); margin-top: 2px; }
.fd-step-head { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.fd-step-head h4 { margin: 0; font-size: 13.5px; font-weight: 600; }
.fd-step-num {
  width: 20px;
  height: 20px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(59,130,246,.14);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 14%, transparent);
  color: var(--dsw-alias-brand-primary, #2563eb);
}
.fd-form-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.16));
}

/* Agent Tool List & Key-Value Rows */
.fd-tool-list { display: flex; flex-direction: column; gap: 8px; }
.fd-tool-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--dsw-radius-sm, 8px);
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.07));
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.12));
}
.fd-kv-list { display: flex; flex-direction: column; gap: 7px; }
.fd-kv-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 6px;
  border-bottom: 1px dashed var(--dsw-alias-border-l1, rgba(128,128,128,.16));
}
.fd-kv-row:last-child { border-bottom: 0; padding-bottom: 0; }

/* Grids & Forms */
.fd-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.fd-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.fd-split-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
@media (max-width: 700px) { .fd-grid-2, .fd-grid-3 { grid-template-columns: 1fr; } }
.fd-field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 8px; min-width: 0; }
.fd-grid-2 .fd-field, .fd-grid-3 .fd-field { margin-bottom: 0; }
.fd-label { font-size: 12px; font-weight: 500; color: var(--dsw-alias-label-secondary, #64748b); }
.fd-input, .fd-select, .fd-textarea {
  width: 100%;
  box-sizing: border-box;
  border: 1px solid var(--dsw-alias-border-l2, var(--dsw-alias-border-l1, rgba(128,128,128,.26)));
  border-radius: var(--dsw-radius-sm, 8px);
  background: var(--dsw-alias-bg-base, transparent);
  color: var(--dsw-alias-label-primary, inherit);
  font: inherit;
  font-size: 12.5px;
  padding: 7px 10px;
  outline: none;
  transition: border-color .14s ease, box-shadow .14s ease;
}
.fd-input:focus, .fd-select:focus, .fd-textarea:focus {
  border-color: var(--dsw-alias-brand-primary, #3b82f6);
  box-shadow: 0 0 0 var(--dsw-focus-ring-width, 2px) var(--dsw-focus-ring-color, rgba(59,130,246,.22));
}
.fd-textarea { resize: vertical; }
.fd-code-editor {
  background: #0f141c;
  color: #e6edf3;
  border-color: rgba(148,163,184,.25);
  line-height: 1.55;
  padding: 12px;
}
.fd-check { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; }
.fd-check input { width: auto; accent-color: var(--dsw-alias-brand-primary, #3b82f6); }
.fd-switch-row { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 600px) { .fd-switch-row { grid-template-columns: 1fr; } }
.fd-switch-card {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 11px 13px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.24));
  border-radius: var(--dsw-radius-md, 10px);
  cursor: pointer;
  background: var(--dsw-alias-bg-base, transparent);
  transition: border-color .15s ease, background .15s ease;
}
.fd-switch-card:hover { border-color: var(--dsw-alias-border-l3, rgba(128,128,128,.4)); }
.fd-switch-card input { margin-top: 3px; accent-color: var(--dsw-alias-brand-primary, #3b82f6); }
.fd-switch-card.is-selected {
  border-color: var(--dsw-alias-brand-primary, #3b82f6);
  background: rgba(59,130,246,.07);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 7%, transparent);
}

/* Buttons */
.fd-btn {
  appearance: none;
  border: 1px solid var(--dsw-alias-border-l2, var(--dsw-alias-border-l1, rgba(128,128,128,.28)));
  border-radius: var(--dsw-radius-sm, 8px);
  background: var(--dsw-alias-bg-layer-1, transparent);
  color: var(--dsw-alias-label-primary, inherit);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  white-space: nowrap;
  transition: background .14s ease, border-color .14s ease, color .14s ease, opacity .14s ease;
}
.fd-btn:hover:not(:disabled) {
  border-color: var(--dsw-alias-border-l3, rgba(128,128,128,.45));
  background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2, rgba(128,128,128,.1)));
}
.fd-btn:disabled { opacity: .48; cursor: default; }
.fd-btn-xs { padding: 4px 10px; font-size: 12px; border-radius: var(--dsw-radius-xs, 7px); }
.fd-btn-primary {
  background: var(--dsw-alias-button-primary-fill, var(--dsw-alias-brand-primary, #2563eb));
  border-color: transparent;
  color: var(--dsw-alias-label-primary-foreground, #fff);
}
.fd-btn-primary:hover:not(:disabled) {
  background: var(--dsw-alias-button-primary-hover, var(--dsw-alias-brand-primary, #1d4ed8));
  border-color: transparent;
  color: var(--dsw-alias-label-primary-foreground, #fff);
}
.fd-btn-danger {
  border-color: rgba(239,68,68,.45);
  border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 45%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
  background: transparent;
}
.fd-btn-danger:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover-danger, rgba(239,68,68,.1));
  border-color: var(--dsw-alias-state-error-primary, #ef4444);
}
.fd-btn-ghost { border-color: transparent; background: transparent; color: var(--dsw-alias-label-secondary, #64748b); }
.fd-btn-ghost:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-layer-2, rgba(128,128,128,.1)));
  border-color: transparent;
  color: var(--dsw-alias-label-primary, inherit);
}
.fd-icon-btn {
  appearance: none;
  border: 0;
  width: 28px;
  height: 28px;
  border-radius: var(--dsw-radius-xs, 7px);
  background: transparent;
  color: var(--dsw-alias-label-secondary, #64748b);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: background .14s ease, color .14s ease;
}
.fd-icon-btn:hover { background: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,.12)); color: var(--dsw-alias-label-primary, inherit); }

/* Badges */
.fd-badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 550; white-space: nowrap; }
.fd-badge-ok { background: rgba(22,163,74,.14); background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 14%, transparent); color: var(--dsw-alias-state-success-primary, #16a34a); }
.fd-badge-info { background: rgba(37,99,235,.14); background: color-mix(in srgb, var(--dsw-alias-brand-primary, #2563eb) 14%, transparent); color: var(--dsw-alias-brand-primary, #2563eb); }
.fd-badge-purple { background: rgba(139,92,246,.15); color: #8b5cf6; }
.fd-badge-warn { background: rgba(217,119,6,.15); background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 15%, transparent); color: var(--dsw-alias-state-warn-primary, #d97706); }
.fd-badge-err { background: rgba(220,38,38,.14); background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #dc2626) 14%, transparent); color: var(--dsw-alias-state-error-primary, #dc2626); }
.fd-badge-subtle { background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.14)); color: var(--dsw-alias-label-secondary, #64748b); }

/* Alerts */
.fd-alert { padding: 10px 13px; border-radius: var(--dsw-radius-sm, 9px); font-size: 12.5px; margin-bottom: 10px; border: 1px solid transparent; }
.fd-alert-ok { background: rgba(22,163,74,.09); background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 9%, transparent); border-color: rgba(22,163,74,.28); border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary, #16a34a) 28%, transparent); }
.fd-alert-warn { background: rgba(217,119,6,.09); background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 9%, transparent); border-color: rgba(217,119,6,.32); border-color: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #d97706) 32%, transparent); }
.fd-alert-err { background: rgba(220,38,38,.09); background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #dc2626) 9%, transparent); border-color: rgba(220,38,38,.32); border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #dc2626) 32%, transparent); }

/* KPI Stats */
.fd-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(115px, 1fr)); gap: 8px; margin: 2px 0 4px; }
.fd-stat {
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.16));
  border-radius: var(--dsw-radius-sm, 9px);
  padding: 9px 11px;
  background: var(--dsw-alias-bg-base, transparent);
  text-align: left;
  min-width: 0;
}
.fd-stat-btn {
  appearance: none;
  font: inherit;
  color: inherit;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  transition: border-color .14s ease, background .14s ease;
}
.fd-stat-btn:hover, .fd-stat-btn.is-active {
  border-color: var(--dsw-alias-brand-primary, #3b82f6);
  background: var(--dsw-alias-interactive-bg-hover, rgba(59,130,246,.05));
}
.fd-stat-link { font-size: 11px; font-weight: 550; color: var(--dsw-alias-brand-primary, #2563eb); }
.fd-stat-val { font-size: 15px; font-weight: 650; margin-top: 3px; }
.fd-stat-sub { font-size: 11px; color: var(--dsw-alias-label-secondary, #64748b); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Port Chips & Port List Controls */
.fd-port-chips { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-top: 2px; }
.fd-port-chip {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 550;
  background: var(--dsw-alias-bg-layer-1, rgba(128,128,128,.12));
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.2));
  color: var(--dsw-alias-label-primary, inherit);
  white-space: nowrap;
}
.fd-port-chip.is-more {
  background: rgba(37,99,235,.12);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #2563eb) 12%, transparent);
  border-color: transparent;
  color: var(--dsw-alias-brand-primary, #2563eb);
}
.fd-link-btn {
  appearance: none;
  border: 0;
  background: transparent;
  padding: 0;
  font: inherit;
  font-size: 12px;
  font-weight: 550;
  color: var(--dsw-alias-brand-primary, #2563eb);
  cursor: pointer;
}
.fd-link-btn:hover { text-decoration: underline; }
.fd-port-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.fd-port-search-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: 1;
  min-width: 180px;
  max-width: 340px;
  justify-content: flex-end;
}
.fd-port-search { padding: 5px 9px; font-size: 12px; }
.fd-filter-pill {
  appearance: none;
  border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.22));
  border-radius: 999px;
  background: transparent;
  color: var(--dsw-alias-label-secondary, #64748b);
  font: inherit;
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 10px;
  cursor: pointer;
  transition: background .14s ease, border-color .14s ease, color .14s ease;
}
.fd-filter-pill:hover { color: var(--dsw-alias-label-primary, inherit); background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.08)); }
.fd-filter-pill.is-active {
  border-color: var(--dsw-alias-brand-primary, #3b82f6);
  background: rgba(37,99,235,.12);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #2563eb) 12%, transparent);
  color: var(--dsw-alias-brand-primary, #2563eb);
  font-weight: 600;
}
.fd-port-table-wrap { max-height: 360px; overflow-y: auto; }
.fd-port-table-wrap thead th { position: sticky; top: 0; z-index: 1; background: var(--dsw-alias-bg-layer-1, #fff); backdrop-filter: blur(6px); }

/* Tables */
.fd-table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.18)); border-radius: var(--dsw-radius-md, 10px); }
.fd-table { width: 100%; border-collapse: collapse; font-size: 12.2px; }
.fd-table th, .fd-table td { text-align: left; padding: 8px 11px; border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.14)); }
.fd-table th { color: var(--dsw-alias-label-secondary, #64748b); font-weight: 550; font-size: 11.5px; white-space: nowrap; background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.06)); }
.fd-table td:last-child { white-space: nowrap; }
.fd-table tbody tr:hover td { background: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,.04)); }
.fd-table tr:last-child td { border-bottom: 0; }

/* Dark Terminal Console */
.fd-term {
  border-radius: var(--dsw-radius-md, 10px);
  overflow: hidden;
  border: 1px solid rgba(148,163,184,.22);
  background: #0d1117;
  color: #e6edf3;
}
.fd-term-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 7px 11px;
  background: #161b22;
  border-bottom: 1px solid rgba(148,163,184,.16);
}
.fd-term-dots { display: inline-flex; gap: 5px; }
.fd-term-dots i { width: 8px; height: 8px; border-radius: 999px; display: inline-block; opacity: .75; }
.fd-term-dots i.is-r { background: #f87171; }
.fd-term-dots i.is-y { background: #fbbf24; }
.fd-term-dots i.is-g { background: #34d399; }
.fd-term-title { font-size: 11.5px; color: #94a3b8; font-family: var(--dsw-font-mono, monospace); }
.fd-term-copy {
  appearance: none;
  border: 1px solid rgba(148,163,184,.25);
  border-radius: 6px;
  background: rgba(255,255,255,.04);
  color: #cbd5e1;
  font-size: 11px;
  padding: 2px 8px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.fd-term-copy:hover { background: rgba(255,255,255,.1); color: #fff; }
.fd-term-body {
  margin: 0;
  padding: 11px 13px;
  font-family: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  font-size: 12px;
  line-height: 1.58;
  max-height: 240px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  color: #dbe7f3;
}
.fd-term-body.is-tall { max-height: 360px; }

/* Empty States */
.fd-empty {
  border: 1px dashed var(--dsw-alias-border-l2, rgba(128,128,128,.28));
  border-radius: var(--dsw-radius-lg, 14px);
  padding: 28px 18px;
  text-align: center;
  background: var(--dsw-alias-bg-base, transparent);
}
.fd-empty-icon {
  width: 42px;
  height: 42px;
  border-radius: 12px;
  margin: 0 auto 10px;
  background: var(--dsw-alias-bg-layer-2, rgba(128,128,128,.1));
  color: var(--dsw-alias-label-secondary, #64748b);
  display: flex;
  align-items: center;
  justify-content: center;
}

.fd-key-preview { font-size: 11.5px; padding: 6px 9px; border-radius: 7px; border: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.25)); margin-top: 4px; word-break: break-all; }
.fd-key-preview.is-ok { border-color: rgba(34,197,94,.4); color: var(--dsw-alias-state-success-primary, #16a34a); }
.fd-key-preview.is-warn { border-color: rgba(245,158,11,.4); color: var(--dsw-alias-state-warn-primary, #d97706); }
.fd-key-preview.is-err { border-color: rgba(239,68,68,.4); color: var(--dsw-alias-state-error-primary, #dc2626); }

/* Floating Toast */
.fd-toast {
  position: fixed;
  right: 22px;
  bottom: 22px;
  z-index: 10001;
  padding: 10px 15px;
  border-radius: var(--dsw-radius-md, 10px);
  font-size: 12.5px;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  box-shadow: var(--dsw-elevation-prominent, 0 10px 30px rgba(0,0,0,.22));
  border: 1px solid var(--dsw-elevation-stroke-color, var(--dsw-alias-border-l2, rgba(128,128,128,.28)));
  background: var(--dsw-alias-bg-layer-1, #1e2430);
  color: var(--dsw-alias-label-primary, #fff);
  max-width: 440px;
  animation: fd-pop .16s ease-out;
}
.fd-toast-ok { border-color: rgba(34,197,94,.55); border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary, #22c55e) 55%, transparent); }
.fd-toast-err { border-color: rgba(239,68,68,.55); border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 55%, transparent); }

/* Frosted Modal */
.fd-modal-mask {
  position: fixed;
  inset: 0;
  z-index: 9999;
  background: rgba(15,23,42,.52);
  backdrop-filter: blur(4px);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}
.fd-modal {
  width: min(100%, 560px);
  max-height: 88vh;
  overflow: auto;
  border-radius: var(--dsw-radius-xl, 16px);
  border: 1px solid var(--dsw-elevation-stroke-color, var(--dsw-alias-border-l2, rgba(128,128,128,.28)));
  background: var(--dsw-alias-bg-layer-1, #1a1e29);
  color: var(--dsw-alias-label-primary, inherit);
  box-shadow: var(--dsw-elevation-prominent, 0 24px 60px rgba(0,0,0,.35));
  animation: fd-pop .16s ease-out;
}
.fd-modal.is-wide { width: min(100%, 740px); }
.fd-modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 15px 18px;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.18));
}
.fd-modal-head h3 { margin: 0; font-size: 15px; font-weight: 600; }
.fd-modal-body { padding: 16px 18px 18px; }
.fd-modal-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--dsw-alias-border-l1, rgba(128,128,128,.16));
}

/* Mobile & Compact Viewport Refinements (<= 640px) */
@media (max-width: 640px) {
  .fd-root { gap: 11px; }
  .fd-hero-card { padding: 10px 11px; gap: 3px; }
  .fd-hero-val { font-size: 15.5px; }
  .fd-hero-sub { font-size: 11px; }
  .fd-topbar { flex-wrap: nowrap; gap: 8px; }
  .fd-topbar > .fd-btn { flex-shrink: 0; }
  .fd-seg-tabs { flex: 1; min-width: 0; }
  .fd-seg-tab { padding: 7px 10px; font-size: 12px; min-height: 34px; }
  .fd-toolbar { flex-direction: column; align-items: stretch; gap: 8px; }
  .fd-toolbar > .fd-actions { width: 100%; }
  .fd-card { padding: 12px 13px; border-radius: var(--dsw-radius-md, 12px); }
  .fd-card-head { gap: 8px; margin-bottom: 10px; }
  .fd-detail-banner { padding: 12px 13px; margin-bottom: 12px; }
  .fd-detail-panel > *:not(.fd-detail-banner) { margin-left: 12px; margin-right: 12px; }
  .fd-detail-panel > *:last-child { margin-bottom: 12px; }
  .fd-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; }
  .fd-stat { padding: 8px 10px; }
  .fd-stat-val { font-size: 14px; overflow-wrap: anywhere; }
  .fd-port-toolbar { flex-direction: column; align-items: stretch; }
  .fd-port-search-wrap { max-width: none; width: 100%; }
  .fd-port-table-wrap { max-height: 300px; }
  .fd-node-foot { flex-wrap: wrap; gap: 6px; }
  .fd-kv-row { flex-wrap: wrap; gap: 4px; }
  .fd-btn { min-height: 36px; padding: 7px 12px; }
  .fd-btn-xs { min-height: 32px; padding: 5px 10px; }
  .fd-icon-btn { width: 34px; height: 34px; }
  .fd-subtab { padding: 8px 11px; min-height: 36px; }
  .fd-form-footer { flex-direction: column-reverse; align-items: stretch; }
  .fd-form-footer > .fd-btn { width: 100%; }
  .fd-term-body { max-height: 200px; font-size: 11.5px; }
  .fd-term-body.is-tall { max-height: 270px; }
  .fd-table th, .fd-table td { padding: 7px 9px; font-size: 11.8px; }
  /* Bottom-sheet modal on mobile */
  .fd-modal-mask { align-items: flex-end; padding: 0; }
  .fd-modal, .fd-modal.is-wide {
    width: 100%;
    max-height: 90dvh;
    border-radius: 16px 16px 0 0;
    border-bottom: 0;
    border-left: 0;
    border-right: 0;
  }
  .fd-modal-head {
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--dsw-alias-bg-layer-1, #1a1e29);
    padding: 13px 15px;
  }
  .fd-modal-body { padding: 13px 15px calc(18px + env(safe-area-inset-bottom, 0px)); }
  .fd-modal-foot { flex-direction: column-reverse; align-items: stretch; }
  .fd-modal-foot > .fd-btn, .fd-modal-foot > a.fd-btn { width: 100%; }
  /* Centered full-width toast on mobile */
  .fd-toast {
    left: 12px;
    right: 12px;
    bottom: calc(14px + env(safe-area-inset-bottom, 0px));
    max-width: none;
    justify-content: center;
  }
}
@media (max-width: 640px) and (pointer: coarse) {
  .fd-input, .fd-select, .fd-textarea { font-size: 16px; }
}
`;

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('plugins.bundle.config', () => ctx.slots.register({
          name: 'plugins.bundle.config',
          key: PKG_NAME,
        }, FrpdeckBundleConsole));

        ctx.slots.inject('plugins.detail.badge', () => ctx.slots.register({
          name: 'plugins.detail.badge',
          id: 'frpdeck-status-badge',
        }, FrpdeckDetailBadge));

        ctx.slots.inject('plugins.detail.actions', () => ctx.slots.register({
          name: 'plugins.detail.actions',
          id: 'frpdeck-header-actions',
        }, FrpdeckDetailActions));
      },
    };
  },
});
