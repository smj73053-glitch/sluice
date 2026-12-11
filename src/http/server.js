import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { now, timingSafeStr } from '../core/util.js';
import { runLab, getLastLab } from '../lab/run.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const WEB = path.join(ROOT, 'web');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json',
};
const MAX_BODY = 2 * 1024 * 1024;

function allowsTool(set, full) {
  if (set.has(full) || set.has('*')) return true;
  const server = full.split('/')[0];
  return set.has(`${server}/*`);
}

function secHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    ...extra,
  };
}

const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'";

const API_CSP = "default-src 'none'; frame-ancestors 'none'";

function json(res, code, body, extra = {}) {
  const data = JSON.stringify(body);
  res.writeHead(code, secHeaders({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    'Content-Security-Policy': API_CSP,
    ...extra,
  }));
  res.end(data);
}

function fail(res, code, message, detail = null) {
  json(res, code, { error: { message, ...(detail ? { detail } : {}) } });
}

async function readBody(req) {
  const len = Number(req.headers['content-length'] || 0);
  if (len > MAX_BODY) throw Object.assign(new Error('body_too_large'), { status: 413 });
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error('body_too_large'), { status: 413 });
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJson(req) {
  const type = String(req.headers['content-type'] || '');
  if (!type.includes('application/json')) throw Object.assign(new Error('content_type_required'), { status: 415 });
  const raw = await readBody(req);
  try { return JSON.parse(raw || '{}'); } catch { throw Object.assign(new Error('invalid_json'), { status: 400 }); }
}

export async function startServer({
  engine, gateway, token, host = '127.0.0.1', port = 8787,
  log = console.log, demo = false, allowedOrigins = [],
}) {
  const startedAt = now();
  const buckets = new Map();
  const sse = new Set();
  let labRunning = false;

  // Extra origins (e.g. a TLS reverse proxy) must be explicit. They extend the
  // Host and Origin allowlists; they never disable the checks.
  const extraOrigins = new Set();
  const originHosts = [];
  for (const raw of allowedOrigins) {
    try {
      const u = new URL(raw);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
      extraOrigins.add(u.origin);
      originHosts.push(u.host);
    } catch { /* invalid origin ignored */ }
  }
  const allowedHosts = new Set(
    [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`, host === '0.0.0.0' ? null : `${host}:${port}`, ...originHosts].filter(Boolean),
  );

  // Per-IP SSE connection limit
  const sseCounts = new Map();
  const MAX_SSE_PER_IP = 10;

  function rateLimited(ip) {
    const t = now();
    const b = buckets.get(ip) || { count: 0, reset: t + 60000 };
    if (t > b.reset) { b.count = 0; b.reset = t + 60000; }
    b.count += 1;
    buckets.set(ip, b);
    return b.count > 1200;
  }

  function checkHostAllowed(hostHeader, clientIp) {
    if (allowedHosts.has(hostHeader)) return true;
    // When binding to 0.0.0.0, reject Host: localhost unless request actually comes from loopback
    if (host === '0.0.0.0' && (hostHeader === `localhost:${port}` || hostHeader === `127.0.0.1:${port}` || hostHeader === `[::1]:${port}`)) {
      const loopback = clientIp === '127.0.0.1' || clientIp === '::1' || clientIp === '::ffff:127.0.0.1';
      if (!loopback) return false;
    }
    return false;
  }

  function authed(req, url) {
    const h = req.headers.authorization;
    if (typeof h === 'string' && /^Bearer\s+/i.test(h)) {
      return timingSafeStr(h.replace(/^Bearer\s+/i, '').trim(), token);
    }
    const alt = req.headers['x-sluice-token'];
    if (typeof alt === 'string' && timingSafeStr(alt, token)) return true;
    // Query-param token removed for security (prevents token leakage via URLs/logs)
    return false;
  }

  function sameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return true;
    if (extraOrigins.has(origin)) return true;
    try {
      const u = new URL(origin);
      return (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1') && u.port === String(port);
    } catch { return false; }
  }

  const server = http.createServer(async (req, res) => {
    const ip = req.socket.remoteAddress || 'unknown';
    if (rateLimited(ip)) return fail(res, 429, 'rate_limited');
    const hostHeader = String(req.headers.host || '');
    if (!checkHostAllowed(hostHeader, ip)) return fail(res, 421, 'host_not_allowed');
    const url = new URL(req.url, `http://${hostHeader}`);
    try {
      /* ------------------------------------------------------------- static */
      if (req.method === 'GET' && !url.pathname.startsWith('/api/') && url.pathname !== '/mcp') {
        const file = url.pathname === '/' ? '/index.html' : url.pathname;
        if (!/^\/[a-zA-Z0-9._-]+$/.test(file) || file.includes('..')) return fail(res, 404, 'not_found');
        const full = path.resolve(WEB, '.' + file);
        if (full !== WEB && !full.startsWith(WEB + path.sep)) return fail(res, 404, 'not_found');
        let body;
        try { body = fs.readFileSync(full); } catch { return fail(res, 404, 'not_found'); }
        const ext = path.extname(file);
        res.writeHead(200, secHeaders({
          'Content-Type': MIME[ext] || 'application/octet-stream',
          'Content-Length': body.length,
          'Cache-Control': file === '/index.html' ? 'no-store' : 'no-cache',
          ...(ext === '.html' ? { 'Content-Security-Policy': CSP } : {}),
        }));
        return res.end(body);
      }

      if (url.pathname === '/api/health') {
        return json(res, 200, {
          ok: true, service: 'sluice', version: '1.0.0', mode: engine.policy.mode,
          uptimeSeconds: Math.round((now() - startedAt) / 1000), time: now(),
        });
      }

      if (!authed(req, url)) return fail(res, 401, 'unauthorized');
      if (req.method !== 'GET' && !sameOrigin(req)) return fail(res, 403, 'cross_origin_denied');

      /* ---------------------------------------------------------------- MCP */
      if (url.pathname === '/mcp' && req.method === 'GET') {
        // Streamable HTTP spec: GET returns SSE stream for server-to-client messages
        // Require auth and session ID
        if (!authed(req, url)) return fail(res, 401, 'unauthorized');
        const sid = req.headers['mcp-session-id'];
        if (!sid) return fail(res, 400, 'mcp_session_id_required');

        res.writeHead(200, secHeaders({
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        }));
        res.write(`event: hello\ndata: ${JSON.stringify({ sessionId: sid })}\n\n`);
        const client = { res };
        sse.add(client);
        const unsub = engine.audit.onEvent((rec) => {
          // Only forward events for this session
          if (rec.data?.sid === sid || rec.data?.pendingId?.startsWith('apr_')) {
            try { res.write(`event: audit\ndata: ${JSON.stringify(rec)}\n\n`); } catch { /* closed */ }
          }
        });
        const hb = setInterval(() => {
          try { res.write(': keepalive\n\n'); } catch { /* closed */ }
        }, 20000);
        hb.unref?.();
        req.on('close', () => { clearInterval(hb); unsub(); sse.delete(client); });
        return;
      }

      if (url.pathname === '/mcp' && req.method === 'POST') {
        const raw = await readBody(req);
        let msg;
        try { msg = JSON.parse(raw); } catch { return fail(res, 400, 'invalid_json'); }
        const sid = req.headers['mcp-session-id'] || null;
        const messages = Array.isArray(msg) ? msg : [msg];
        const out = [];
        let sessionId = null;
        for (const m of messages) {
          const r = await gateway.handleRpc(m, { sessionId: sid });
          if (r.sessionId) sessionId = r.sessionId;
          if (m.id === undefined) continue;
          if (r.error) out.push({ jsonrpc: '2.0', id: m.id, error: r.error });
          else out.push({ jsonrpc: '2.0', id: m.id, result: r.result });
        }
        if (out.length === 0) {
          res.writeHead(202, secHeaders({ 'Mcp-Session-Id': sessionId || sid || '' }));
          return res.end();
        }
        return json(res, 200, Array.isArray(msg) ? out : out[0], sessionId ? { 'Mcp-Session-Id': sessionId } : {});
      }
      if (url.pathname === '/mcp' && req.method === 'GET') return fail(res, 405, 'sse_not_supported_for_mcp');

      /* --------------------------------------------------------------- API */
      if (req.method === 'GET' && url.pathname === '/api/state') {
        return json(res, 200, {
          stats: engine.stats(),
          sessions: engine.listSessions(),
          tools: engine.listTools(),
          gateway: gateway ? gateway.health() : [],
          policy: {
            mode: engine.policy.mode,
            defaultEffect: engine.policy.defaultEffect,
            session: engine.policy.session,
            sinks: engine.policy.sinks,
            tools: Object.entries(engine.policy.tools).map(([name, r]) => ({
              name, class: r.class, trust: r.trust, sensitivity: r.sensitivity,
              requiresApproval: r.requiresApproval,
              allowDomains: r.allowDomains, allowPaths: r.allowPaths,
            })),
          },
          audit: { head: engine.audit.prev, seq: engine.audit.seq },
          uptimeSeconds: Math.round((now() - startedAt) / 1000),
          demo,
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/events') {
        const limit = Math.min(Number(url.searchParams.get('limit') || 200), 1000);
        const before = url.searchParams.get('before');
        const type = url.searchParams.get('type');
        return json(res, 200, { events: engine.audit.list({ limit, before: before ? Number(before) : null, type }) });
      }

      if (req.method === 'GET' && url.pathname === '/api/stream') {
        // Per-IP SSE connection limit
        const sseCount = sseCounts.get(ip) || 0;
        if (sseCount >= MAX_SSE_PER_IP) return fail(res, 429, 'sse_limit_exceeded');
        sseCounts.set(ip, sseCount + 1);

        res.writeHead(200, secHeaders({
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        }));
        res.write(`event: hello\ndata: ${JSON.stringify({ seq: engine.audit.seq })}\n\n`);
        const client = { res };
        sse.add(client);
        const unsub = engine.audit.onEvent((rec) => {
          try { res.write(`event: audit\ndata: ${JSON.stringify(rec)}\n\n`); } catch { /* closed */ }
        });
        const hb = setInterval(() => {
          try { res.write(': keepalive\n\n'); } catch { /* closed */ }
        }, 20000);
        hb.unref?.();
        req.on('close', () => {
          clearInterval(hb);
          unsub();
          sse.delete(client);
          const c = sseCounts.get(ip) || 0;
          if (c > 0) sseCounts.set(ip, c - 1);
        });
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/pending') {
        return json(res, 200, { pending: engine.pendingList() });
      }

      if (req.method === 'POST' && /^\/api\/pending\/[A-Za-z0-9_]+\/decision$/.test(url.pathname)) {
        const id = url.pathname.split('/')[3];
        const body = await readJson(req);
        if (typeof body.approve !== 'boolean') return fail(res, 400, 'approve_boolean_required');
        const r = engine.decideApproval(id, body.approve, {
          by: String(req.headers['x-sluice-actor'] || body.by || 'dashboard').slice(0, 80),
          note: String(body.note ?? ''),
        });
        if (!r.ok) return fail(res, 409, r.reason);
        return json(res, 200, { ok: true, decision: r.decision, expiresAt: r.expiresAt ?? null });
      }

      if (req.method === 'GET' && url.pathname === '/api/tools') {
        return json(res, 200, { tools: engine.listTools() });
      }

      if (req.method === 'POST' && /^\/api\/tools\/.+\/approve$/.test(url.pathname)) {
        const full = decodeURIComponent(url.pathname.slice('/api/tools/'.length, -'/approve'.length));
        const r = engine.approveTool(full);
        if (!r.ok) return fail(res, 404, r.reason);
        return json(res, 200, r);
      }

      if (req.method === 'POST' && /^\/api\/tools\/.+\/canonical$/.test(url.pathname)) {
        const full = decodeURIComponent(url.pathname.slice('/api/tools/'.length, -'/canonical'.length));
        const body = await readJson(req);
        const bareName = body.bareName;
        if (!bareName || typeof bareName !== 'string') return fail(res, 400, 'bareName_required');
        const r = engine.setCanonicalTool(bareName, full);
        if (!r.ok) return fail(res, 400, r.reason);
        return json(res, 200, r);
      }

      if (req.method === 'GET' && url.pathname === '/api/sessions') {
        return json(res, 200, { sessions: engine.listSessions() });
      }

      if (req.method === 'POST' && url.pathname === '/api/sessions') {
        const body = await readJson(req);
        const created = engine.createSession({
          label: String(body.label ?? 'api-session').slice(0, 80),
          tools: Array.isArray(body.tools) ? body.tools.map(String) : undefined,
          ttlSeconds: body.ttlSeconds ? Math.min(Number(body.ttlSeconds), engine.policy.session.ttlSeconds) : undefined,
          origin: 'api',
        });
        return json(res, 201, created);
      }

      if (req.method === 'POST' && /^\/api\/sessions\/[A-Za-z0-9_]+\/kill$/.test(url.pathname)) {
        const sid = url.pathname.split('/')[3];
        return json(res, 200, engine.killSession(sid));
      }

      if (req.method === 'POST' && url.pathname === '/api/kill-all') {
        return json(res, 200, engine.killAll());
      }

      if (req.method === 'GET' && url.pathname === '/api/audit/verify') {
        return json(res, 200, engine.audit.verify());
      }

      if (req.method === 'GET' && url.pathname === '/api/audit/export') {
        res.writeHead(200, secHeaders({
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Content-Disposition': `attachment; filename="sluice-audit-${startedAt}.jsonl"`,
          'Cache-Control': 'no-store',
        }));
        // Stream audit records to avoid OOM on large logs
        const stream = fs.createReadStream(engine.audit.file, { encoding: 'utf8' });
        stream.on('error', () => res.end());
        stream.pipe(res);
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/v1/execute') {
        const lease = req.headers['x-sluice-lease'];
        if (typeof lease !== 'string') return fail(res, 401, 'lease_required');
        const body = await readJson(req);
        const sid = String(body.session ?? '');
        const v = engine.verifyLease(lease, sid);
        if (!v.ok) return fail(res, 401, `lease_${v.reason}`);
        // Verify tool is in lease allowlist
        const leaseTools = new Set(v.payload.tools ?? []);
        const full = String(body.tool ?? '');
        if (!/^[A-Za-z0-9_-]+\/[A-Za-z0-9_.-]+$/.test(full)) return fail(res, 400, 'invalid_tool_name');
        const [server, ...rest] = full.split('/');
        if (!allowsTool(leaseTools, full)) return fail(res, 403, 'tool_not_in_lease');
        const r = await engine.runCall({
          sid, tool: full, args: body.args ?? {},
          extract: (x) => (typeof x === 'string' ? x : JSON.stringify(x)),
          executor: async () => {
            const child = gateway?.children.get(server);
            if (!child) throw new Error(`server ${server} is not connected`);
            return child.callTool(rest.join('/'), body.args ?? {});
          },
        });
        return json(res, r.decision === 'deny' ? 403 : r.error ? 502 : 200, r);
      }

      if (req.method === 'POST' && url.pathname === '/api/lab/run') {
        if (labRunning) return fail(res, 409, 'lab_already_running');
        labRunning = true;
        try {
          const result = await runLab(engine, gateway);
          return json(res, 200, result);
        } finally {
          labRunning = false;
        }
      }
      if (req.method === 'GET' && url.pathname === '/api/lab/results') {
        return json(res, 200, { result: getLastLab() });
      }

      return fail(res, 404, 'not_found');
    } catch (err) {
      const status = err.status ?? 500;
      if (status >= 500) log(`http error: ${err.stack || err.message}`);
      return fail(res, status, status >= 500 ? 'internal_error' : err.message);
    }
  });

  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  return {
    server,
    port: addr.port,
    host: addr.address,
    close: () => new Promise((resolve) => {
      for (const c of sse) { try { c.res.end(); } catch { /* ignore */ } }
      server.close(() => resolve());
    }),
  };
}
