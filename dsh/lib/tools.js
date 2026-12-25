const STATUS_OUTPUT = {
  type: 'object',
  additionalProperties: true,
  properties: {
    ok: { type: 'boolean' },
    summary: { type: 'string' },
    nodes: { type: 'array', items: { type: 'object' } },
    clients: { type: 'array', items: { type: 'object' } },
    backups: { type: 'array', items: { type: 'object' } },
  },
  required: ['ok', 'summary'],
};

const ACTION_OUTPUT = {
  type: 'object',
  additionalProperties: true,
  properties: {
    ok: { type: 'boolean' },
    message: { type: 'string' },
  },
  required: ['ok', 'message'],
};

export const FRPDECK_TOOL_CATALOG = [
  {
    name: 'frpdeck_status',
    desc: '查询已纳管服务端、实时隧道/客户端与本地备份状态',
  },
  {
    name: 'frpdeck_client_control',
    desc: '启停、热重载内置 frpc 客户端与拉取日志',
  },
];

export function registerFrpdeckTools(ctx, runtime) {
  const tools = ctx?.get?.('tools');
  if (!tools || typeof tools.register !== 'function') return [];
  const disposers = [];
  const add = def => {
    try {
      const dispose = tools.register(def);
      if (typeof dispose === 'function') disposers.push(dispose);
    } catch {}
  };

  add({
    name: 'frpdeck_status',
    description: 'Inspect FRPDeck managed frps servers, optional live tunnel overview of a specific node, built-in frpc clients, and encrypted local server backups.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        node: { type: 'string', description: 'Optional node ID or display name to also query its live online tunnels and clients.' },
      },
      required: [],
    },
    output: {
      schema: STATUS_OUTPUT,
      render: (_args, value) => [{ type: 'text', text: value.summary }],
    },
    async execute(args) {
      const [nodes, clients, backups] = await Promise.all([
        runtime.apiJSON('GET', '/api/v1/nodes'),
        runtime.apiJSON('GET', '/api/v1/clients'),
        runtime.apiJSON('GET', '/api/v1/backups'),
      ]);
      let overview = null;
      if (args.node) {
        const target = (nodes || []).find(n => n.id === args.node || n.name === args.node);
        if (!target) throw new Error(`未找到节点: ${args.node}`);
        overview = await runtime.apiJSON('GET', `/api/v1/nodes/${encodeURIComponent(target.id)}/overview`);
      }
      const lines = [
        `FRPDeck 状态: ${nodes.length} 个服务端节点, ${clients.length} 个客户端配置, ${backups.length} 份本地备份`,
      ];
      for (const n of nodes || []) {
        const mode = n.hubEnabled ? (n.hubLoggedIn ? `Hub(${n.hubUsername}/${n.hubRole})` : 'Hub(未登录)') : 'Dashboard';
        lines.push(`- 节点 ${n.name} (${n.id}): ${n.host}:${n.bindPort} [${mode}]`);
      }
      for (const c of clients || []) {
        const state = c.builtin?.running ? `内置运行中 PID=${c.builtin.pid}` : '未启动';
        lines.push(`- 客户端 ${c.name} (${c.id}): -> ${c.serverAddr}:${c.serverPort} (${(c.proxies || []).length} 条隧道, ${state})`);
      }
      if (overview) {
        lines.push(`实时监控 (${overview.node?.name}): online=${overview.online}, 在线隧道=${(overview.proxies || []).length}, 已连客户端=${(overview.clients || []).length}`);
        for (const p of overview.proxies || []) {
          const remote = p.conf?.remotePort ? `:${p.conf.remotePort}` : (p.conf?.customDomains?.join(',') || p.conf?.subdomain || '-');
          lines.push(`  · ${p.name} [${p.type}] ${p.status} ${remote}`);
        }
      }
      return { ok: true, summary: lines.join('\n'), nodes, clients, backups, overview };
    },
  });

  add({
    name: 'frpdeck_client_control',
    description: 'Start, stop, hot-reload, or tail logs of a managed built-in frpc client in FRPDeck.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        client: { type: 'string', description: 'Client ID or name.' },
        action: { type: 'string', enum: ['start', 'stop', 'reload', 'logs'], description: 'Operation to perform.' },
        lines: { type: 'integer', description: 'Tail line count when action is logs (default 60).' },
      },
      required: ['client', 'action'],
    },
    output: {
      schema: ACTION_OUTPUT,
      render: (_args, value) => [{ type: 'text', text: value.message }],
    },
    async execute(args) {
      const clients = await runtime.apiJSON('GET', '/api/v1/clients');
      const target = (clients || []).find(c => c.id === args.client || c.name === args.client);
      if (!target) throw new Error(`未找到客户端: ${args.client}`);
      const id = encodeURIComponent(target.id);
      if (args.action === 'logs') {
        const n = Math.max(10, Math.min(500, Number(args.lines) || 60));
        const res = await runtime.apiJSON('GET', `/api/v1/clients/${id}/logs?lines=${n}`);
        return { ok: true, message: res.logs || '(日志为空)' };
      }
      await runtime.apiJSON('POST', `/api/v1/clients/${id}/${args.action}`, {});
      return { ok: true, message: `客户端 ${target.name} 执行 ${args.action} 成功。` };
    },
  });

  return disposers;
}

/**
 * Hot-toggleable controller for exposing FRPDeck tools to DSH Agents.
 * Defaults to disabled so DSH Agent tool lists remain compact unless opted in.
 */
export function createFrpdeckToolsController(ctx, runtime) {
  let active = false;
  let disposers = [];

  function unregisterAll() {
    for (const d of disposers.splice(0)) {
      try { d(); } catch {}
    }
    active = false;
  }

  function sync(enabled) {
    const want = Boolean(enabled);
    if (want === active) return active;
    if (want) {
      disposers = registerFrpdeckTools(ctx, runtime);
      active = disposers.length > 0;
    } else {
      unregisterAll();
    }
    return active;
  }

  return {
    sync,
    isActive: () => active,
    registeredCount: () => disposers.length,
    catalog: () => FRPDECK_TOOL_CATALOG,
    dispose: unregisterAll,
  };
}
