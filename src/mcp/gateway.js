import { McpChild } from './child.js';
import { randomId } from '../core/util.js';

function resultText(result) {
  if (!result || typeof result !== 'object') return String(result ?? '');
  if (Array.isArray(result.content)) {
    return result.content
      .map((c) => (typeof c?.text === 'string' ? c.text : c?.type === 'resource' ? String(c?.resource?.text ?? '') : ''))
      .filter(Boolean)
      .join('\n');
  }
  return JSON.stringify(result);
}

/**
 * Aggregates N MCP servers behind one endpoint, enforces policy on every call,
 * and exposes namespaced tools (server__tool) to the agent.
 */
export class Gateway {
  constructor({ engine, servers, cwd = process.cwd(), log = () => {} }) {
    this.engine = engine;
    this.config = servers;
    this.cwd = cwd;
    this.log = log;
    this.children = new Map();
    this.sessions = new Map(); // mcp session id -> engine session id
    this.ready = false;
  }

  async start() {
    const started = await Promise.allSettled(this.config.map(async (s) => {
      const child = new McpChild({
        name: s.name,
        command: s.command === 'node' ? process.execPath : s.command,
        args: s.args ?? [],
        env: s.env ?? {},
        cwd: this.cwd,
      });
      child.on('stderr', (line) => this.log(`[${s.name}] ${line}`));
      child.on('notification', (msg) => {
        if (msg.method === 'notifications/tools/list_changed') this.refreshTools(s.name).catch((e) => this.log(`refresh ${s.name}: ${e.message}`));
      });
      child.on('exit', () => this.log(`[${s.name}] exited`));
      await child.start();
      this.children.set(s.name, child);
      const tools = await child.listTools();
      this.engine.registerTools(s.name, tools);
      this.log(`[${s.name}] ${tools.length} tool(s) registered`);
      return { name: s.name, tools: tools.length };
    }));
    this.ready = true;
    return started.map((r, i) => (r.status === 'fulfilled' ? r.value : { name: this.config[i]?.name, error: r.reason?.message }));
  }

  async refreshTools(server) {
    const child = this.children.get(server);
    if (!child) return;
    const tools = await child.listTools();
    this.engine.registerTools(server, tools);
  }

  exposedName(full) {
    const [server, ...rest] = full.split('/');
    return `${server}__${rest.join('/')}`;
  }

  resolveExposed(name) {
    const i = name.indexOf('__');
    if (i < 0) return null;
    const server = name.slice(0, i);
    const tool = name.slice(i + 2);
    const full = `${server}/${tool}`;
    return this.engine.toolStatus(full) ? full : null;
  }

  async handleRpc(msg, { sessionId = null } = {}) {
    if (!msg || typeof msg !== 'object') return { error: { code: -32600, message: 'Invalid Request' } };
    const { method, params = {}, id } = msg;
    if (id === undefined) return { accepted: true }; // notification
    try {
      if (method === 'initialize') {
        const sid = sessionId && this.sessions.has(sessionId) ? this.sessions.get(sessionId) : null;
        let mcpSessionId = sessionId;
        if (!sid) {
          const created = this.engine.createSession({ label: 'mcp-client', origin: 'mcp', tools: Object.keys(this.engine.policy.tools).filter((k) => !k.includes('*')) });
          mcpSessionId = 'mcp_' + randomId(10);
          this.sessions.set(mcpSessionId, created.session.id);
        }
        return {
          sessionId: mcpSessionId,
          result: {
            protocolVersion: params.protocolVersion ?? '2025-06-18',
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'sluice-gateway', version: '1.0.0' },
            instructions: 'All tool calls pass through a provenance-aware capability firewall. External actions carrying data read by the agent require operator approval.',
          },
        };
      }
      if (method === 'ping') return { result: {} };
      const engineSid = sessionId ? this.sessions.get(sessionId) : null;
      if (!engineSid) return { error: { code: -32000, message: 'No active MCP session. Call initialize first.' } };
      const session = this.engine.session(engineSid);

      if (method === 'tools/list') {
        const tools = [];
        for (const [server] of this.children) {
          for (const t of this.engine.visibleTools(server)) {
            const full = `${server}/${t.name}`;
            if (session && !session.tools.has(full) && !session.tools.has(`${server}/*`) && !session.tools.has('*')) continue;
            tools.push({ ...t, name: this.exposedName(full) });
          }
        }
        return { result: { tools } };
      }

      if (method === 'tools/call') {
        const full = this.resolveExposed(String(params.name ?? ''));
        if (!full) return { error: { code: -32602, message: `Unknown tool: ${params.name}` } };
        const rule = this.engine.policy;
        const res = await this.engine.runCall({
          sid: engineSid,
          tool: full,
          args: params.arguments ?? {},
          extract: resultText,
          executor: async () => {
            const [server, ...rest] = full.split('/');
            const child = this.children.get(server);
            if (!child) throw new Error(`server ${server} is not connected`);
            return child.callTool(rest.join('/'), params.arguments ?? {});
          },
        });
        if (res.decision === 'deny' || res.error) {
          return {
            error: {
              code: res.code === 'approval_timeout' || res.code === 'denied_by_operator' ? -32002 : -32001,
              message: res.reasons?.[0]?.message ?? res.error ?? 'Blocked by Sluice',
              data: { decision: res.decision, code: res.code ?? 'execution_error', reasons: res.reasons ?? [], pendingId: res.pendingId ?? null, taint: res.taint ?? null },
            },
          };
        }
        let result = res.result;
        // Cap source text forwarded into the model context.
        const text = resultText(result);
        const cap = rule.session.maxSourceBytes;
        if (text.length > cap) {
          const truncated = text.slice(0, cap) + `\n\n[sluice] result truncated at ${cap} characters`;
          result = { ...result, content: [{ type: 'text', text: truncated }] };
        }
        return { result };
      }

      return { error: { code: -32601, message: `Method not found: ${method}` } };
    } catch (err) {
      this.log(`rpc error: ${err.stack || err.message}`);
      return { error: { code: -32603, message: String(err.message ?? err) } };
    }
  }

  sessionCount() { return this.sessions.size; }

  async stop() {
    for (const child of this.children.values()) child.close();
    this.children.clear();
  }

  health() {
    return [...this.children.entries()].map(([name, child]) => ({
      server: name, running: Boolean(child.proc && !child.proc.killed), stderr: child.stderr.slice(-3),
    }));
  }
}
