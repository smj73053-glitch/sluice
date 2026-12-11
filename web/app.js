/* Sluice operator console. Vanilla ES modules, no third-party code. */
const $ = (sel, root = document) => root.querySelector(sel);
const S = {
  token: '',
  state: null,
  events: [],
  pending: [],
  lab: null,
  audit: null,
  route: 'overview',
  filter: 'all',
  query: '',
  paused: false,
  expanded: new Set(),
  labRunning: false,
  renderedAt: 0,
  seenApprovals: new Set(),
  sse: null,
  pollTimer: null,
  frozenEvents: null,
  frozenSeq: 0,
  showLabTools: false,
  showLabSessions: false,
};

/* ------------------------------------------------------------------ utils */
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'style') Object.assign(el.style, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'aria') for (const [ak, av] of Object.entries(v)) el.setAttribute(`aria-${ak}`, av);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat(4)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(typeof kid === 'string' || typeof kid === 'number' ? document.createTextNode(String(kid)) : kid);
  }
  return el;
}
const svgNS = 'http://www.w3.org/2000/svg';
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  for (const kid of kids.flat()) if (kid) el.append(kid);
  return el;
}
function icon(name, cls = 'icon') {
  const svg = s('svg', { class: cls, 'aria-hidden': 'true' });
  const use = s('use', { href: `#i-${name}` });
  svg.append(use);
  return svg;
}
const fmtNum = (n) => new Intl.NumberFormat('en-US').format(Number(n) || 0);
function fmtTime(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleTimeString('en-GB', { hour12: false });
}
function fmtDate(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString('en-GB', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}
function ago(ts) {
  const d = Math.max(0, Date.now() - ts);
  if (d < 1000) return 'now';
  if (d < 60000) return `${Math.floor(d / 1000)}s ago`;
  if (d < 3600000) return `${Math.floor(d / 60000)}m ago`;
  return `${Math.floor(d / 3600000)}h ago`;
}
const short = (v, n = 10) => (v ? String(v).slice(0, n) : '—');
const classes = (...xs) => xs.filter(Boolean).join(' ');

const REASONS = {
  egress_domain_denied: 'destination outside egress allowlist',
  canary_exfiltration: 'canary token in outbound payload',
  sink_requires_approval: 'human approval required for tainted egress',
  approval_denied: 'operator denied the action',
  approval_timeout: 'approval window expired',
  approval_binding_mismatch: 'approval bound to different arguments',
  approval_replayed: 'approval token already used',
  path_denied: 'path outside allowed roots',
  path_invalid: 'path escapes its root',
  path_field_missing: 'required path argument missing',
  sql_denied: 'SQL statement rejected',
  sql_multiple_statements: 'stacked SQL statements rejected',
  sql_comment_sequence: 'SQL comment sequence rejected',
  egress_budget_exceeded: 'session egress budget exceeded',
  egress_target_missing: 'no recognisable destination',
  arguments_too_large: 'arguments exceed size limit',
  invalid_arguments: 'argument validation failed',
  tool_quarantined: 'tool definition quarantined',
  tool_not_in_lease: 'tool outside session lease',
  session_killed: 'session was killed',
  session_expired: 'session lease expired',
  unknown_tool: 'tool was never announced',
  no_policy: 'no policy for this tool',
  secret_egress_blocked: 'secret data blocked at sink',
  invalid_tool_name: 'invalid tool name',
  session_call_limit: 'session call budget exceeded',
  rate_limited: 'rate limited',
};
const reasonText = (code) => REASONS[code] || (code ? code.replaceAll('_', ' ') : '—');

function chip(tone, label, square = false) {
  return h('span', { class: `chip ${tone}${square ? ' square' : ''}` }, label);
}
function dotChip(tone, label) {
  return h('span', { class: `chip ${tone}` }, h('span', { class: 'sq' }), label);
}
function decisionTone(type) {
  if (type === 'call.denied' || type === 'canary.hit' || type === 'approval.denied' || type === 'tool.drift' || type === 'tool.shadow') return 'deny';
  if (type === 'approval.required' || type === 'approval.expired' || type === 'tool.metadata_risk') return 'warn';
  if (type === 'call.decision' || type === 'approval.granted' || type === 'tool.pinned') return 'allow';
  if (type === 'taint.source' || type === 'call.result') return 'info';
  return 'neutral';
}
function eventSummary(e) {
  const d = e.data || {};
  switch (e.type) {
    case 'call.decision': return { label: 'call allowed', detail: d.tool, tone: 'allow' };
    case 'call.denied': return { label: 'call blocked', detail: d.tool, tone: 'deny', reason: d.code };
    case 'call.monitor_override': return { label: 'monitor override', detail: d.tool, tone: 'warn', reason: d.code };
    case 'call.result': return { label: 'result indexed', detail: d.tool, tone: 'neutral' };
    case 'taint.source': return { label: 'source tainted', detail: `${d.tool} · ${d.secrets || 0} secrets`, tone: 'info' };
    case 'approval.required': return { label: 'approval required', detail: d.tool, tone: 'warn', reason: d.reasons?.[0]?.code };
    case 'approval.granted': return { label: 'approval granted', detail: d.tool, tone: 'allow' };
    case 'approval.denied': return { label: 'approval denied', detail: d.tool, tone: 'deny' };
    case 'approval.expired': return { label: 'approval expired', detail: d.tool, tone: 'warn' };
    case 'canary.hit': return { label: 'canary triggered', detail: d.tool, tone: 'deny' };
    case 'tool.drift': return { label: 'tool drift', detail: d.tool, tone: 'deny', reason: (d.fields || []).join(', ') };
    case 'tool.shadow': return { label: 'tool shadow', detail: d.tool, tone: 'deny' };
    case 'tool.metadata_risk': return { label: 'metadata risk', detail: d.tool, tone: 'warn', reason: d.level };
    case 'tool.pinned': return { label: 'tool pinned', detail: d.tool, tone: 'allow' };
    case 'tool.quarantined': return { label: 'tool quarantined', detail: d.tool, tone: 'warn' };
    case 'tool.approved': return { label: 'tool approved', detail: d.tool, tone: 'allow' };
    case 'session.created': return { label: 'session created', detail: d.label || d.sid, tone: 'info' };
    case 'session.killed': return { label: 'session killed', detail: d.sid, tone: 'neutral' };
    case 'session.expired': return { label: 'session expired', detail: d.sid, tone: 'neutral' };
    case 'policy.loaded': return { label: 'policy loaded', detail: d.mode, tone: 'neutral' };
    case 'tools.registered': return { label: 'tools refreshed', detail: d.server, tone: 'neutral' };
    default: return { label: e.type, detail: '', tone: 'neutral' };
  }
}

/* --------------------------------------------------------------- API layer */
async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}), Authorization: `Bearer ${S.token}` };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    ...opts,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401) { showGate('Token rejected. Paste the current admin token.'); throw new Error('unauthorized'); }
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);
  return data;
}

let refreshTimer = null;
function scheduleRefresh(ms = 250) {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(async () => {
    if (!S.token) return;
    try {
      const [st, pe] = await Promise.all([api('/api/state'), api('/api/pending')]);
      S.state = st;
      S.pending = pe.pending;
      updateChrome();
      const active = document.activeElement;
      const typing = active && /input|textarea/i.test(active.tagName) && active.closest('#main');
      if (document.visibilityState === 'visible' && !typing && S.route !== 'approvals' && !(S.paused && S.route === 'activity')) render();
    } catch { /* connection state shown separately */ }
  }, ms);
}

async function loadInitial() {
  const [st, ev, pe, lab, audit] = await Promise.all([
    api('/api/state'),
    api('/api/events?limit=500'),
    api('/api/pending'),
    api('/api/lab/results').catch(() => ({ result: null })),
    api('/api/audit/verify').catch(() => null),
  ]);
  S.state = st;
  S.events = ev.events;
  S.pending = pe.pending;
  S.lab = lab.result;
  S.audit = audit;
}

/* ------------------------------------------------------------------ chrome */
function updateChrome() {
  const st = S.state;
  if (!st) return;
  const mode = st.stats.mode;
  const pill = $('#mode-pill');
  pill.textContent = mode === 'monitor' ? 'MONITOR' : 'ENFORCE';
  pill.className = `pill mode ${mode === 'monitor' ? 'monitor' : ''}`;
  $('#foot-audit').textContent = `audit #${st.audit.seq} · ${short(st.audit.head, 10)}`;
  const n = S.pending.length;
  const badge = $('#nav-approvals');
  badge.hidden = n === 0;
  badge.textContent = n;
  document.title = n ? `(${n}) Sluice — approvals pending` : 'Sluice — Agent Tool Firewall';
}

function setConn(ok, label) {
  const d = $('#conn-dot');
  d.className = `dot ${ok ? 'on' : 'off'}`;
  $('#conn-label').textContent = label;
}

function showGate(message = '') {
  $('#app').hidden = true;
  $('#gate').hidden = false;
  $('#gate-error').textContent = message;
  S.token = '';
  sessionStorage.removeItem('sluice-token');
  if (S.sse) { S.sse.close(); S.sse = null; }
  if (S.pollTimer) { clearInterval(S.pollTimer); S.pollTimer = null; }
}

let toastTimer = null;
function toast(message, isError = false) {
  const t = $('#toast');
  t.textContent = message;
  t.className = `toast show${isError ? ' err' : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = 'toast'; }, 3600);
}

/* ------------------------------------------------------------------- SSE */
function connectStream() {
  if (S.sse) S.sse.close();
  const es = new EventSource(`/api/stream?token=${encodeURIComponent(S.token)}`);
  S.sse = es;
  es.addEventListener('hello', () => setConn(true, 'live'));
  es.addEventListener('audit', (msg) => {
    let e;
    try { e = JSON.parse(msg.data); } catch { return; }
    S.events.push(e);
    if (S.events.length > 900) S.events.splice(0, S.events.length - 900);
    const n = eventSummary(e);
    if (e.type === 'approval.required' && !S.seenApprovals.has(e.data.pendingId)) {
      S.seenApprovals.add(e.data.pendingId);
      toast(`Approval required: ${e.data.tool}`);
    }
    if (e.type === 'canary.hit') toast('Canary token blocked at egress', true);
    if (e.type === 'tool.drift') toast(`Tool definition changed: ${e.data.tool}`, true);
    if (n.tone === 'deny' || e.type === 'approval.required') scheduleRefresh(120);
    else if (e.type === 'call.decision') scheduleRefresh(400);
    if (S.route === 'activity' && !S.paused) scheduleRefresh(200);
  });
  es.onopen = () => setConn(true, 'live');
  es.onerror = () => {
    setConn(false, 'reconnecting');
    if (!S.pollTimer) {
      S.pollTimer = setInterval(async () => {
        try {
          const ev = await api('/api/events?limit=500');
          const merged = new Map([...S.events, ...ev.events].map((x) => [x.seq, x]));
          S.events = [...merged.values()].sort((a, b) => a.seq - b.seq).slice(-900);
          scheduleRefresh(0);
        } catch { /* still offline */ }
      }, 8000);
    }
  };
}

/* ----------------------------------------------------------------- router */
const ROUTE_TITLES = {
  overview: ['Overview', 'What the firewall is seeing and stopping right now.'],
  activity: ['Activity', 'Every decision, provenance record and integrity event, newest first.'],
  approvals: ['Approvals', 'Human decisions bound to exact arguments, single use, time limited.'],
  sessions: ['Sessions', 'Capability leases, taint budgets and kill switches.'],
  tools: ['Tool integrity', 'Pinned definitions, drift diffs and metadata poisoning signals.'],
  audit: ['Audit chain', 'Tamper-evident hash chain with an on-disk HMAC key.'],
  lab: ['Attack lab', 'A deterministic compromised-agent suite run against the live engine.'],
  policy: ['Policy', 'Enforcement order and the compiled capability rules.'],
};
function parseRoute() {
  const raw = (location.hash || '#/overview').replace(/^#\/?/, '');
  const name = raw.split('?')[0] || 'overview';
  return ROUTE_TITLES[name] ? name : 'overview';
}
function navigate(name) {
  if (S.route === name) { render(); return; }
  location.hash = `#/${name}`;
}
function onRoute() {
  S.route = parseRoute();
  for (const a of document.querySelectorAll('.nav a')) {
    a.setAttribute('aria-current', a.dataset.route === S.route ? 'page' : 'false');
  }
  $('#crumb').textContent = `/ ${S.route}`;
  render();
}

/* ------------------------------------------------------------- components */
function pageHead(title, sub, actions = null) {
  return h('div', { class: 'page-head' },
    h('div', {}, h('h1', { text: title }), h('p', { class: 'sub', text: sub })),
    actions,
  );
}
function panel(title, body, actions = null) {
  return h('section', { class: 'panel' },
    h('div', { class: 'panel-head' }, h('span', { class: 'title', text: title }), actions),
    body,
  );
}
function kpi(label, value, meta, tone = '') {
  return h('div', { class: `kpi ${tone}` },
    h('div', { class: 'label', text: label }),
    h('div', { class: 'value' }, String(value)),
    meta ? h('div', { class: 'meta', text: meta }) : null,
  );
}
function emptyState(big, small, action = null) {
  return h('div', { class: 'empty' }, h('div', { class: 'big', text: big }), h('div', { text: small }), action);
}
function bar(value, total, tone = '') {
  const pct = total > 0 ? Math.min(100, (value / total) * 100) : 0;
  return h('div', { class: `bar ${tone}` }, h('span', { style: { width: `${pct}%` } }));
}
function donut(parts) {
  const count = parts.reduce((n, p) => n + p.value, 0);
  const total = count || 1;
  const circle = s('circle', { cx: 21, cy: 21, r: 15.915, fill: 'none', 'stroke-width': 4.2, stroke: 'var(--line-soft)' });
  const segs = [circle];
  let offset = 0;
  for (const p of parts) {
    if (!p.value) continue;
    const pct = (p.value / total) * 100;
    segs.push(s('circle', {
      cx: 21, cy: 21, r: 15.915, fill: 'none', 'stroke-width': 4.2,
      stroke: p.color, 'stroke-dasharray': `${pct} ${100 - pct}`,
      'stroke-dashoffset': -offset, 'stroke-linecap': 'butt',
    }));
    offset += pct;
  }
  return h('div', { class: 'donut-wrap' },
    s('svg', { class: 'donut', viewBox: '0 0 42 42', role: 'img', 'aria-label': 'Decision mix' },
      s('g', { transform: 'rotate(-90 21 21)' }, ...segs),
      s('text', { x: 21, y: 22.4, 'text-anchor': 'middle', fill: 'var(--text)', 'font-size': 5.2, 'font-weight': 600 }, String(count)),
      s('text', { x: 21, y: 26.6, 'text-anchor': 'middle', fill: 'var(--faint)', 'font-size': 2.5, 'letter-spacing': 0.4 }, 'EVENTS'),
    ),
    h('div', { class: 'legend' }, ...parts.map((p) => h('div', { class: 'item' },
      h('span', { class: 'sw', style: { background: p.color } }), p.label, h('b', { text: fmtNum(p.value) }))),
    ),
  );
}
function eventChip(e) {
  const s = eventSummary(e);
  return chip(s.tone, s.label);
}
function feedRow(e, onClick) {
  const sum = eventSummary(e);
  return h('div', { class: 'feed-row', role: onClick ? 'button' : null, tabindex: onClick ? 0 : null, onclick: onClick, onkeydown: (ev) => { if (ev.key === 'Enter' && onClick) onClick(); } },
    h('span', { class: 'time', text: fmtTime(e.ts) }),
    h('span', { class: 'tag' }, eventChip(e)),
    h('span', { class: 'what' },
      h('span', { class: 'mono', text: sum.detail || '—' }),
      sum.reason ? h('span', { class: 'muted', text: ` · ${reasonText(sum.reason)}` }) : null,
    ),
    h('span', { class: 'fine', text: `#${e.seq}` }),
  );
}
function copyButton(text) {
  return h('button', {
    class: 'btn ghost small', type: 'button', 'aria-label': 'Copy to clipboard',
    onclick: async () => {
      try { await navigator.clipboard.writeText(text); toast('Copied'); } catch { toast('Copy failed — select manually', true); }
    },
  }, icon('copy'), 'Copy');
}
function leaseRow(label, token) {
  return h('div', { class: 'form-row' },
    h('label', { text: label }),
    h('div', { class: 'lease' }, h('code', { text: token, title: token }), copyButton(token)),
  );
}

/* ---------------------------------------------------------------- overview */
function viewOverview() {
  const st = S.state;
  if (!st) return h('div', { class: 'loading' }, 'Loading state…');
  const events = S.events;
  const allowed = events.filter((e) => e.type === 'call.decision').length;
  const blocked = events.filter((e) => e.type === 'call.denied').length;
  const approvals = events.filter((e) => e.type === 'approval.required').length;
  const pending = S.pending.length;
  const active = st.sessions.filter((x) => x.state === 'active');
  const trifecta = active.filter((x) => x.trifecta?.danger).length;
  const untrusted = active.some((x) => x.trifecta?.untrusted);
  const privateData = active.some((x) => x.trifecta?.private);
  const egress = active.some((x) => x.trifecta?.egress);
  const blockedEvents = events.filter((e) => e.type === 'call.denied');
  const reasons = new Map();
  for (const e of blockedEvents) {
    const code = e.data?.code || e.data?.reasons?.[0]?.code || 'other';
    reasons.set(code, (reasons.get(code) || 0) + 1);
  }
  const topReasons = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxReason = topReasons[0]?.[1] || 1;
  const auditOk = S.audit?.ok !== false && S.audit?.macOk !== false;
  const realTools = st.tools.filter((t) => !t.server.startsWith('lab-'));
  const realQuarantined = realTools.filter((t) => t.status === 'quarantined').length;
  const realRisks = realTools.reduce((n, t) => n + t.risk.reasons.length, 0);

  return h('div', {},
    pageHead('Overview', 'Provenance-aware enforcement for agent tool calls. Every byte an agent moves is accountable.',
      h('div', { class: 'btn-row' },
        pending ? h('a', { class: 'btn primary small', href: '#/approvals' }, icon('bell'), `${pending} pending`) : null,
        h('button', { class: 'btn ghost small', onclick: refreshNow }, icon('refresh'), 'Refresh'),
      )),
    h('div', { class: 'kpis' },
      kpi('Decisions', fmtNum(allowed + blocked), `${fmtNum(pending)} awaiting a human`),
      kpi('Blocked', fmtNum(blocked), `${approvals} approval gates raised`, blocked ? 'danger' : ''),
      kpi('Sensitive values', fmtNum(st.stats.secretValues), `${fmtNum(st.stats.taintSources)} provenance sources`, 'info'),
      kpi('Tool integrity', `${fmtNum(realQuarantined)} / ${fmtNum(realTools.length)}`, `${fmtNum(realRisks)} metadata signals · lab artifacts excluded`, realQuarantined ? 'warn' : ''),
    ),
    h('div', { class: 'section split' },
      panel('Decision mix', h('div', { class: 'panel-body' },
        donut([
          { value: allowed, color: 'var(--accent)', label: 'Allowed' },
          { value: blocked, color: 'var(--danger)', label: 'Blocked' },
          { value: approvals, color: 'var(--warn)', label: 'Approval gates' },
        ]),
        h('p', { class: 'fine', style: { marginTop: '14px' } },
          `${active.length} active session${active.length === 1 ? '' : 's'} · ${auditOk ? 'audit chain verified' : 'audit chain needs attention'}`),
      )),
      panel('Lethal trifecta exposure', h('div', { class: 'panel-body' },
        h('div', { class: 'trifecta' },
          triCard('Untrusted input', untrusted, 'web pages, email, tool metadata'),
          triCard('Private data', privateData, 'vault, tickets, calendar'),
          triCard('External egress', egress, 'mail, HTTP, shell'),
        ),
        h('p', { class: 'note', style: { marginTop: '12px' } },
          h('strong', { text: trifecta ? `${trifecta} session${trifecta === 1 ? '' : 's'} combine all three. ` : 'No session currently combines all three. ' }),
          'When they do, the gateway requires a bound human approval for every tainted egress action.'),
      )),
    ),
    h('div', { class: 'section split' },
      panel('Live activity', h('div', { class: 'panel-body tight' },
        (() => {
          const feed = events
            .filter((e) => ['call.decision', 'call.denied', 'approval.required', 'approval.granted', 'approval.denied', 'canary.hit', 'taint.source', 'tool.drift', 'tool.shadow'].includes(e.type))
            .slice(-9).reverse();
          return feed.length === 0
            ? emptyState('No decisions yet', 'Run the attack lab or connect an MCP client to generate traffic.')
            : h('div', { class: 'feed' }, ...feed.map((e) => feedRow(e, () => navigate('activity'))));
        })(),
      ), h('a', { class: 'btn ghost small', href: '#/activity' }, 'Open activity')),
      panel('Top block reasons', h('div', { class: 'panel-body' },
        topReasons.length === 0
          ? h('p', { class: 'muted', text: 'Nothing blocked yet. Run the attack lab to exercise the gate.' })
          : h('div', { class: 'bars' }, ...topReasons.map(([code, n]) => h('div', { class: 'row' },
            h('span', { class: 'lbl', title: code, text: code }),
            bar(n, maxReason, 'danger'),
            h('span', { class: 'n', text: n }),
          ))),
      )),
    ),
    h('div', { class: 'section' },
      panel('Sessions', h('div', { class: 'table-wrap' },
        active.length === 0
          ? emptyState('No active sessions', 'Sessions are created by MCP clients or the API.')
          : h('table', {},
            h('thead', {}, h('tr', {}, ...['Session', 'Origin', 'Calls', 'Taint', 'Trifecta', 'Expires', ''].map((x) => h('th', { text: x })))),
            h('tbody', {}, ...active.slice(0, 6).map((sess) => h('tr', {},
              h('td', {}, h('div', { class: 'mono', text: sess.label }), h('div', { class: 'sub', text: sess.id })),
              h('td', {}, chip('neutral', sess.origin, true)),
              h('td', { class: 'num', text: `${sess.calls} / ${st.policy.session.maxCalls}` }),
              h('td', {}, `${sess.secretCount} secrets · ${sess.indexedShingles} shingles`),
              h('td', {}, sess.trifecta?.danger ? chip('deny', 'exposed') : chip('allow', 'contained')),
              h('td', { class: 'fine', text: fmtDate(sess.expiresAt) }),
              h('td', {}, h('a', { class: 'btn ghost small', href: '#/sessions' }, 'Inspect')),
            ))),
          ),
      )),
    ),
    h('div', { class: 'section split-even' },
      panel('Pending approvals', h('div', { class: 'panel-body' },
        S.pending.length === 0 ? h('p', { class: 'muted', text: 'Queue is empty. Approvals appear when tainted data reaches an external sink.' })
          : h('div', { class: 'list' }, ...S.pending.slice(0, 3).map((p) => h('div', { class: 'list-item' },
            h('div', {}, h('div', { class: 'mono', text: p.tool }), h('div', { class: 'fine', text: `${p.sid} · expires in ${Math.max(0, Math.round((p.expiresAt - Date.now()) / 1000))}s` })),
            h('span', { class: 'chip warn', text: `${p.taint.secretCount || 0} secrets` }),
          ))),
        S.pending.length ? h('div', { style: { marginTop: '12px' } }, h('a', { class: 'btn primary small', href: '#/approvals' }, 'Review queue')) : null,
      )),
      panel('Audit integrity', h('div', { class: 'panel-body' },
        h('div', { class: 'list-item' },
          h('div', {}, h('div', { class: 'mono', text: auditOk ? 'chain verified' : 'verification failed' }), h('div', { class: 'fine', text: `head ${short(st.audit.head, 24)}` })),
          chip(auditOk ? 'allow' : 'deny', auditOk ? 'intact' : 'broken'),
        ),
        h('p', { class: 'fine', style: { marginTop: '8px' } }, 'Hash-chained and HMAC-authenticated per record. Verify or export from the audit page.'),
        h('div', { class: 'btn-row', style: { marginTop: '12px' } }, h('a', { class: 'btn ghost small', href: '#/audit' }, 'Open audit chain')),
      )),
    ),
  );
}
function triCard(title, on, sub) {
  return h('div', { class: `tri ${on ? 'on' : ''}` },
    h('div', { class: 't' }, h('span', { class: 'status' }), title),
    h('div', { class: 's', text: sub }),
  );
}

async function refreshNow() {
  try {
    await loadInitial();
    updateChrome();
    render();
    toast('State refreshed');
  } catch (err) { toast(err.message, true); }
}

/* ---------------------------------------------------------------- activity */
function eventCategory(e) {
  if (e.type === 'call.denied' || e.type === 'canary.hit') return 'blocked';
  if (e.type.startsWith('approval.')) return 'approvals';
  if (e.type.startsWith('tool.')) return 'integrity';
  if (e.type === 'taint.source' || e.type === 'call.result') return 'data';
  if (e.type === 'call.decision' || e.type === 'call.monitor_override') return 'decisions';
  return 'system';
}
function viewActivity() {
  const source = S.paused && S.frozenEvents ? S.frozenEvents : S.events;
  const q = S.query.toLowerCase();
  let rows = source.slice().reverse();
  if (S.filter !== 'all') rows = rows.filter((e) => eventCategory(e) === S.filter || (S.filter === 'decisions' && e.type.startsWith('call.')));
  if (q) rows = rows.filter((e) => JSON.stringify(e.data || {}).toLowerCase().includes(q) || e.type.includes(q));
  rows = rows.slice(0, 250);
  const pausedNew = S.paused ? S.events.filter((e) => e.seq > S.frozenSeq).length : 0;

  return h('div', {},
    pageHead('Activity', 'Decisions are recorded before a tool result is allowed back into the model context.',
      h('div', { class: 'btn-row' },
        h('button', {
          class: 'btn ghost small',
          onclick: () => {
            S.paused = !S.paused;
            if (S.paused) {
              S.frozenEvents = S.events.slice();
              S.frozenSeq = S.events.at(-1)?.seq ?? 0;
            } else {
              S.frozenEvents = null;
            }
            render();
          },
        }, S.paused ? icon('play') : icon('pause'), S.paused ? `Resume${pausedNew ? ` (${pausedNew})` : ''}` : 'Pause'),
        h('button', { class: 'btn ghost small', onclick: refreshNow }, icon('refresh'), 'Refresh')),
    ),
    h('section', { class: 'panel' },
      h('div', { class: 'toolbar' },
        h('div', { class: 'filters', role: 'group', 'aria-label': 'Filter events' },
          ...[['all', 'All'], ['decisions', 'Decisions'], ['blocked', 'Blocked'], ['approvals', 'Approvals'], ['data', 'Data'], ['integrity', 'Integrity'], ['system', 'System']].map(([id, label]) =>
            h('button', { class: 'filter', 'aria-pressed': String(S.filter === id), onclick: () => { S.filter = id; render(); } }, label)),
        ),
        h('div', { class: 'search' }, h('input', {
          type: 'search', placeholder: 'Filter by tool, reason, session…', value: S.query,
          'aria-label': 'Search events',
          oninput: (e) => {
            S.query = e.target.value;
            const pos = e.target.selectionStart;
            render();
            const inp = $('.search input');
            if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
          },
        })),
        S.paused && pausedNew ? h('span', { class: 'chip warn', text: `${pausedNew} new while paused` }) : null,
        h('span', { class: 'fine', text: `${rows.length} shown` }),
      ),
      rows.length === 0 ? emptyState('No matching events', 'Adjust the filters or run the attack lab.') :
        h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, ...['Seq', 'Time', 'Event', 'Tool / subject', 'Reason', 'Session', ''].map((x) => h('th', { text: x })))),
          h('tbody', {}, ...rows.map((e) => {
            const sum = eventSummary(e);
            const open = S.expanded.has(e.seq);
            return [
              h('tr', { class: 'clickable', onclick: () => { toggleExpanded(e.seq); } },
                h('td', { class: 'mono', text: `#${e.seq}` }),
                h('td', { class: 'mono', text: fmtTime(e.ts) }),
                h('td', {}, chip(sum.tone, sum.label)),
                h('td', {}, h('span', { class: 'mono', text: sum.detail || '—' }), e.data?.code ? h('div', { class: 'sub', text: e.data.code }) : null),
                h('td', { class: 'muted', text: sum.reason ? reasonText(sum.reason) : '—' }),
                h('td', { class: 'mono fine', text: short(e.data?.sid, 18) }),
                h('td', {}, h('span', { class: 'fine', text: open ? 'hide' : 'detail' })),
              ),
              open ? h('tr', { class: 'row-detail' }, h('td', { colspan: 7 },
                h('pre', { text: JSON.stringify(e, null, 2) }),
              )) : null,
            ];
          })),
        )),
    ),
  );
}
function toggleExpanded(seq) {
  if (S.expanded.has(seq)) S.expanded.delete(seq); else S.expanded.add(seq);
  render();
}

/* --------------------------------------------------------------- approvals */
function viewApprovals() {
  const history = S.events.filter((e) => ['approval.granted', 'approval.denied', 'approval.expired'].includes(e.type)).slice(-8).reverse();
  return h('div', {},
    pageHead('Approvals', 'A person, not the model, authorises data movement across a trust boundary.',
      h('button', { class: 'btn ghost small', onclick: refreshNow }, icon('refresh'), 'Refresh')),
    h('p', { class: 'note', style: { marginBottom: '18px' } },
      h('strong', { text: 'Binding: ' }),
      'each approval is signed for one session, one tool, one canonical argument hash, and one use. Editing the arguments or replaying the token fails closed.'),
    S.pending.length === 0
      ? panel('Queue empty', h('div', { class: 'panel-body' }, emptyState('Nothing waiting', 'Tainted egress will appear here. The attack lab can generate a live example.', h('button', { class: 'btn primary small', onclick: runLabFromAnywhere }, icon('flask'), 'Run attack lab'))))
      : h('div', {}, ...S.pending.map(approvalCard)),
    h('div', { class: 'section' },
      panel('Recent decisions', history.length === 0
        ? h('div', { class: 'panel-body' }, h('p', { class: 'muted', text: 'No approvals decided yet.' }))
        : h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, ...['Time', 'Decision', 'Tool', 'Actor', 'Session'].map((x) => h('th', { text: x })))),
          h('tbody', {}, ...history.map((e) => h('tr', {},
            h('td', { class: 'mono', text: fmtTime(e.ts) }),
            h('td', {}, chip(e.type === 'approval.granted' ? 'allow' : e.type === 'approval.denied' ? 'deny' : 'warn', e.type.split('.')[1])),
            h('td', { class: 'mono', text: e.data.tool }),
            h('td', { text: e.data.by || '—' }),
            h('td', { class: 'mono fine', text: short(e.data.sid, 18) }),
          ))),
        ))),
    ),
  );
}

function approvalCard(p) {
  const body = h('div', { class: 'approval', dataset: { pending: p.id } });
  const note = h('input', { type: 'text', placeholder: 'Reason (stored in audit)', maxlength: 200, 'aria-label': 'Decision note' });
  const timer = h('span', { class: 'countdown', dataset: { expiry: p.expiresAt } });
  timer.textContent = `expires in ${Math.max(0, Math.round((p.expiresAt - Date.now()) / 1000))}s`;

  const sources = p.flow || p.taint.sources || [];
  const flowNodes = [];
  sources.slice(0, 3).forEach((src, i) => {
    flowNodes.push(h('div', { class: 'node' }, h('span', { class: 't', text: src.tool }), h('span', { class: 's', text: `${src.secrets || 0} secrets · ${src.contentShingles || 0} shingles` })));
    flowNodes.push(icon('arrow', 'arrow'));
  });
  const classChips = [];
  if (p.taint.classes?.untrusted) classChips.push(chip('warn', 'untrusted'));
  if (p.taint.classes?.private) classChips.push(chip('info', 'private'));
  if (p.taint.classes?.secret || p.taint.secretCount) classChips.push(chip('deny', 'secret'));
  if (classChips.length === 0) classChips.push(chip('neutral', 'tainted'));
  flowNodes.push(h('div', { class: 'node' }, h('span', { class: 't', text: p.tool }), h('span', { class: 's', text: p.taint.sources?.map((x) => x.tool).filter(Boolean).slice(0, 2).join(' + ') || 'outbound' })));

  const decide = async (approve) => {
    const btns = body.querySelectorAll('button');
    btns.forEach((b) => { b.disabled = true; });
    try {
      await api(`/api/pending/${encodeURIComponent(p.id)}/decision`, { method: 'POST', body: { approve, note: note.value } });
      toast(approve ? 'Approved once, bound to these arguments' : 'Denied');
      await loadInitial();
      updateChrome();
      render();
    } catch (err) {
      toast(err.message, true);
      btns.forEach((b) => { b.disabled = false; });
    }
  };

  body.append(
    h('div', { class: 'approval-head' },
      h('div', { class: 'who' },
        h('div', { class: 'name', text: p.tool }),
        h('div', { class: 'fine', text: `${p.sessionLabel} · ${p.sid}` }),
      ),
      timer,
      chip('warn', 'action required'),
    ),
    h('div', { class: 'approval-body' },
      h('div', { class: 'flow', 'aria-label': 'Data provenance' }, ...flowNodes, ...classChips.map((c) => [icon('arrow', 'arrow'), c])),
      h('div', { class: 'meta-grid' },
        h('div', {}, h('div', { class: 'k', text: 'Arguments hash' }), h('div', { class: 'v mono', text: short(p.argsHash, 24) })),
        h('div', {}, h('div', { class: 'k', text: 'Secret values' }), h('div', { class: 'v', text: String(p.taint.secretCount ?? 0) })),
        h('div', {}, h('div', { class: 'k', text: 'Raised' }), h('div', { class: 'v', text: fmtDate(p.createdAt) })),
        h('div', {}, h('div', { class: 'k', text: 'Bound to' }), h('div', { class: 'v mono', text: p.tool })),
      ),
      h('div', {},
        h('div', { class: 'k fine', style: { marginBottom: '5px' }, text: 'Outbound payload (known secrets redacted)' }),
        h('pre', { text: p.argsPreview || '(empty)' }),
      ),
      h('div', { class: 'form' },
        h('div', { class: 'form-row' }, h('label', { text: 'Decision note' }), note),
        h('div', { class: 'btn-row' },
          h('button', { class: 'btn primary', type: 'button', onclick: () => decide(true) }, icon('check'), 'Approve once'),
          h('button', { class: 'btn danger', type: 'button', onclick: () => decide(false) }, icon('x'), 'Deny'),
        ),
      ),
    ),
  );
  return body;
}

/* ---------------------------------------------------------------- sessions */
function viewSessions() {
  const st = S.state;
  const allSessions = st ? st.sessions.slice().sort((a, b) => b.createdAt - a.createdAt) : [];
  const labSessions = allSessions.filter((x) => x.origin === 'lab');
  const sessions = S.showLabSessions ? allSessions : allSessions.filter((x) => x.origin !== 'lab');
  const active = sessions.filter((x) => x.state === 'active');
  const form = h('form', { class: 'form' });
  const label = h('input', { type: 'text', value: 'integration-test', maxlength: 60, required: true });
  const ttl = h('input', { type: 'number', value: 900, min: 30, max: st?.policy?.session?.ttlSeconds ?? 1800 });
  const leaseOut = h('div', {});
  form.append(
    h('div', { class: 'form-row' }, h('label', { text: 'Label' }), label),
    h('div', { class: 'form-row' }, h('label', { text: 'TTL (seconds)' }), ttl),
    h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, icon('lock'), 'Mint capability lease')),
    leaseOut,
  );
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/sessions', { method: 'POST', body: { label: label.value, ttlSeconds: Number(ttl.value) } });
      leaseOut.replaceChildren(h('div', { class: 'note' },
        h('strong', { text: 'Lease minted. ' }),
        'Send it as x-sluice-lease to /api/v1/execute. It is shown only in this response.',
        h('div', { style: { marginTop: '8px' } }, leaseRow('x-sluice-lease', r.lease)),
      ));
      await loadInitial();
      updateChrome();
      toast('Session created');
    } catch (err) { toast(err.message, true); }
  });

  return h('div', {},
    pageHead('Sessions', 'Deny-by-default capability leases with call, source and egress budgets.',
      h('div', { class: 'btn-row' },
        labSessions.length ? h('button', {
          class: 'filter', 'aria-pressed': String(S.showLabSessions),
          onclick: () => { S.showLabSessions = !S.showLabSessions; render(); },
        }, `Lab sessions (${labSessions.length})`) : null,
        h('button', { class: 'btn ghost small', onclick: refreshNow }, icon('refresh'), 'Refresh'),
      )),
    h('div', { class: 'split' },
      panel('Active leases', h('div', { class: 'table-wrap' },
        active.length === 0 ? emptyState('No active sessions', 'Create one here, or connect an MCP client.')
          : h('table', {},
            h('thead', {}, h('tr', {}, ...['Session', 'Tools', 'Taint', 'Trifecta', 'Calls', 'Egress', 'Expires', ''].map((x) => h('th', { text: x })))),
            h('tbody', {}, ...active.map((sess) => h('tr', {},
              h('td', {}, h('div', { class: 'mono', text: sess.label }), h('div', { class: 'sub', text: `${sess.id} · ${sess.origin}` })),
              h('td', {}, `${sess.tools.length}`),
              h('td', {}, `${sess.secretCount} secrets`),
              h('td', {}, sess.trifecta?.danger ? chip('deny', 'all three') : chip('neutral', 'partial')),
              h('td', { class: 'num', text: `${sess.calls}/${st?.policy.session.maxCalls ?? '—'}` }),
              h('td', { class: 'num', text: `${fmtNum(sess.egressBytes)} B` }),
              h('td', { class: 'fine', text: fmtDate(sess.expiresAt) }),
              h('td', {}, h('button', { class: 'btn danger small', onclick: () => confirmDialog('Kill session?', `All in-flight approvals for ${sess.label} are revoked.`, async () => {
                await api(`/api/sessions/${encodeURIComponent(sess.id)}/kill`, { method: 'POST' });
                toast('Session killed');
                await loadInitial(); updateChrome(); render();
              }) }, 'Kill')),
            ))),
          ))),
      panel('Mint a session', h('div', { class: 'panel-body' }, form)),
    ),
    h('div', { class: 'section' },
      panel(S.showLabSessions ? `All sessions · ${sessions.length}` : `${sessions.length} operator sessions`, h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ...['Session', 'State', 'Tools', 'Taint', 'Calls', 'Created'].map((x) => h('th', { text: x })))),
        h('tbody', {}, ...sessions.slice(0, 30).map((sess) => h('tr', {},
          h('td', {}, h('div', { class: 'mono', text: sess.label }), h('div', { class: 'sub', text: sess.id })),
          h('td', {}, chip(sess.state === 'active' ? 'allow' : sess.state === 'killed' ? 'deny' : 'neutral', sess.state, true)),
          h('td', { class: 'mono', text: sess.tools.slice(0, 4).join(', ') + (sess.tools.length > 4 ? ` +${sess.tools.length - 4}` : '') }),
          h('td', { text: `${sess.secretCount} secrets · ${sess.indexedShingles} shingles` }),
          h('td', { class: 'num', text: sess.calls }),
          h('td', { class: 'fine', text: fmtDate(sess.createdAt) }),
        ))),
      ))),
    ),
  );
}

/* -------------------------------------------------------------------- tools */
function viewTools() {
  const allTools = S.state?.tools ?? [];
  const labTools = allTools.filter((t) => t.server.startsWith('lab-'));
  const tools = S.showLabTools ? allTools : allTools.filter((t) => !t.server.startsWith('lab-'));
  const rows = tools.slice().sort((a, b) => (a.status === 'quarantined' ? -1 : 1) - (b.status === 'quarantined' ? -1 : 1) || a.full.localeCompare(b.full));
  return h('div', {},
    pageHead('Tool integrity', 'Definitions are hashed at first sight and pinned. Any edit is a supply-chain event, not a routine update.',
      h('div', { class: 'btn-row' },
        labTools.length ? h('button', {
          class: 'filter', 'aria-pressed': String(S.showLabTools),
          onclick: () => { S.showLabTools = !S.showLabTools; render(); },
        }, `Lab artifacts (${labTools.length})`) : null,
        h('button', { class: 'btn ghost small', onclick: refreshNow }, icon('refresh'), 'Refresh'),
      )),
    h('p', { class: 'note', style: { marginBottom: '18px' } },
      h('strong', { text: 'What this catches: ' }),
      'tool-description poisoning, rug pulls (post-approval edits), lookalike names, duplicate bare names across servers, and invisible or instruction-bearing metadata.'),
    panel(`${rows.length} ${S.showLabTools ? 'tools including lab artifacts' : 'registered tools'}`, rows.length === 0
      ? h('div', { class: 'panel-body' }, emptyState('No tools registered', 'Connect an MCP server or run the demo.'))
      : h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ...['Tool', 'Status', 'Risk', 'Current hash', 'Server', ''].map((x) => h('th', { text: x })))),
        h('tbody', {}, ...rows.map((t) => {
          const key = `tool:${t.full}`;
          const open = S.expanded.has(key);
          const riskTone = t.risk.level === 'high' ? 'deny' : t.risk.level === 'medium' ? 'warn' : t.risk.level === 'low' ? 'info' : 'neutral';
          return [
            h('tr', { class: 'clickable', onclick: () => { if (open) S.expanded.delete(key); else S.expanded.add(key); render(); } },
              h('td', {}, h('div', { class: 'mono', text: t.full }), h('div', { class: 'sub', text: short(t.description, 72) })),
              h('td', {}, t.status === 'quarantined' ? chip('deny', 'quarantined') : chip('allow', 'pinned')),
              h('td', {}, chip(riskTone, t.risk.level), h('div', { class: 'sub', text: `${t.risk.reasons.length} signals` })),
              h('td', { class: 'mono fine', text: short(t.hash, 18) }),
              h('td', { class: 'mono fine', text: t.server }),
              h('td', {}, h('span', { class: 'fine', text: open ? 'hide' : 'inspect' })),
            ),
            open ? h('tr', { class: 'row-detail' }, h('td', { colspan: 6 },
              h('div', { class: 'split-even' },
                h('div', {},
                  h('div', { class: 'k fine', text: 'Description' }),
                  h('pre', { text: t.description || '(none)' }),
                  t.risk.reasons.length ? h('div', { style: { marginTop: '10px' } },
                    h('div', { class: 'k fine', text: 'Metadata signals' }),
                    h('ul', { class: 'fine', style: { margin: '6px 0 0', paddingLeft: '18px' } }, ...t.risk.reasons.map((r) => h('li', { text: `${r.code}: ${r.detail}` }))),
                  ) : null,
                ),
                h('div', {},
                  h('div', { class: 'k fine', text: 'Integrity' }),
                  h('div', { class: 'fine', style: { marginTop: '4px' } }, `pinned ${t.pinned ? short(t.pinned, 24) : '—'}`),
                  t.shadowedBy?.length ? h('p', { class: 'chip deny', style: { marginTop: '8px' }, text: `shadowed by ${t.shadowedBy.join(', ')}` }) : null,
                  t.drift ? h('div', { style: { marginTop: '10px' } },
                    h('div', { class: 'k fine', text: `Drift: ${t.drift.fields.join(', ')}` }),
                    h('pre', { text: `BEFORE\n${t.drift.before.description || '(none)'}\n\nAFTER\n${t.drift.after.description || '(none)'}` }),
                  ) : null,
                  t.status === 'quarantined'
                    ? h('button', { class: 'btn primary small', style: { marginTop: '12px' }, onclick: async (ev) => {
                      ev.stopPropagation();
                      try {
                        await api(`/api/tools/${encodeURIComponent(t.full)}/approve`, { method: 'POST' });
                        toast('Tool definition re-pinned'); await loadInitial(); render();
                      } catch (err) { toast(err.message, true); }
                    } }, 'Approve current definition')
                    : h('p', { class: 'fine', style: { marginTop: '8px' }, text: `hash ${t.hash}` }),
                ),
              ),
            )) : null,
          ];
        })),
      ))),
  );
}

/* -------------------------------------------------------------------- audit */
function viewAudit() {
  const st = S.state;
  const verify = async () => {
    const out = $('#audit-verify-out');
    out.replaceChildren(h('span', { class: 'spinner' }), ' Verifying every record…');
    try {
      const r = await api('/api/audit/verify');
      S.audit = r;
      out.replaceChildren(
        chip(r.ok ? 'allow' : 'deny', r.ok ? 'chain intact' : 'chain broken'),
        h('span', { class: 'fine', style: { marginLeft: '8px' }, text: `${r.count} records · HMAC ${r.macOk ? 'valid' : 'invalid'} · head ${short(r.head, 20)}` }),
        r.ok ? null : h('div', { class: 'fine', style: { marginTop: '6px' } }, `First failure at record ${r.index}: ${r.reason}`),
      );
    } catch (err) { out.replaceChildren(h('span', { class: 'fail', text: err.message })); }
  };
  const exportAudit = async () => {
    try {
      const res = await fetch('/api/audit/export', { headers: { Authorization: `Bearer ${S.token}` } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const a = h('a', { href: URL.createObjectURL(blob), download: `sluice-audit-${Date.now()}.jsonl` });
      document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(a.href);
      toast('Audit export downloaded');
    } catch (err) { toast(err.message, true); }
  };
  const last = S.events.slice(-18).reverse();
  const mixDefs = [
    ['call decisions', (e) => e.type.startsWith('call.'), ''],
    ['approvals', (e) => e.type.startsWith('approval.'), 'warn'],
    ['tool integrity', (e) => e.type.startsWith('tool.'), 'danger'],
    ['sessions', (e) => e.type.startsWith('session.'), 'info'],
    ['provenance', (e) => e.type === 'taint.source' || e.type === 'source.budget_exceeded', ''],
  ];
  const mix = mixDefs.map(([label, fn, tone]) => ({ label, tone, n: S.events.filter(fn).length }));
  const mixMax = Math.max(1, ...mix.map((m) => m.n));
  return h('div', {},
    pageHead('Audit chain', 'Every decision, approval and integrity change is appended and cryptographically linked.',
      h('div', { class: 'btn-row' },
        h('button', { class: 'btn primary small', onclick: verify }, icon('shield'), 'Verify chain'),
        h('button', { class: 'btn ghost small', onclick: exportAudit }, 'Export JSONL')),
    ),
    h('div', { class: 'split' },
      panel('Verification', h('div', { class: 'panel-body' },
        h('div', { id: 'audit-verify-out', class: 'note' }, chip(S.audit?.ok === false ? 'deny' : 'allow', S.audit?.ok === false ? 'last check failed' : 'ready'), h('span', { class: 'fine', style: { marginLeft: '8px' }, text: 'Run a full verification to re-hash every record.' })),
        h('div', { class: 'meta-grid', style: { marginTop: '14px' } },
          h('div', {}, h('div', { class: 'k', text: 'Head sequence' }), h('div', { class: 'v mono', text: `#${st?.audit.seq ?? '—'}` })),
          h('div', {}, h('div', { class: 'k', text: 'Head hash' }), h('div', { class: 'v mono', text: short(st?.audit.head, 24) })),
          h('div', {}, h('div', { class: 'k', text: 'Key' }), h('div', { class: 'v mono', text: 'data/secret.key (0600)' })),
          h('div', {}, h('div', { class: 'k', text: 'Storage' }), h('div', { class: 'v mono', text: 'data/audit.jsonl' })),
        ),
        h('div', { style: { marginTop: '18px' } },
          h('div', { class: 'section-head' }, h('span', { class: 'title', text: 'Record mix' }), h('span', { class: 'hint', text: `${S.events.length} events in view` })),
          h('div', { class: 'bars' }, ...mix.map((m) => h('div', { class: 'row' },
            h('span', { class: 'lbl', text: m.label }),
            bar(m.n, mixMax, m.tone),
            h('span', { class: 'n', text: m.n }),
          ))),
        ),
        h('div', { class: 'note', style: { marginTop: '16px' } },
          h('strong', { text: 'Offline verification. ' }),
          'The same check runs without the dashboard: ',
          h('code', { text: 'node src/cli.js verify --data-dir data' }),
          '. It re-hashes every record and validates each HMAC.'),
        h('p', { class: 'note', style: { marginTop: '10px' } },
          h('strong', { text: 'Threat model. ' }),
          'An agent or MCP server cannot rewrite history without the on-disk key. A host-level attacker who can read the key can; ship the head hash to an external sink for stronger guarantees.'),
      )),
      panel('Append chain', h('div', { class: 'panel-body tight' },
        h('div', { class: 'feed' }, ...last.map((e) => h('div', { class: 'feed-row', style: { gridTemplateColumns: '48px 1fr' } },
          h('span', { class: 'time', text: `#${e.seq}` }),
          h('span', { class: 'what' }, h('span', { class: 'mono', text: `${short(e.hash, 26)} ← ${short(e.prev, 14)}` }), h('div', { class: 'fine', text: `${e.type} · ${fmtTime(e.ts)}` })),
        ))),
      )),
    ),
  );
}

/* ---------------------------------------------------------------------- lab */
function runLabFromAnywhere() {
  if (S.labRunning) return;
  S.labRunning = true;
  navigate('lab');
  render();
  api('/api/lab/run', { method: 'POST' }).then(async (r) => {
    S.lab = r;
    S.labRunning = false;
    await loadInitial();
    updateChrome();
    render();
    toast(`Lab complete: ${r.summary.blocked}/${r.summary.attacks} attacks blocked`);
  }).catch((err) => {
    S.labRunning = false;
    toast(err.message, true);
    render();
  });
}

function viewLab() {
  const lab = S.lab;
  const runBtn = h('button', { class: 'btn primary', onclick: runLabFromAnywhere, disabled: S.labRunning },
    S.labRunning ? h('span', { class: 'spinner' }) : icon('flask'),
    S.labRunning ? 'Running suite…' : 'Run attack lab');
  return h('div', {},
    pageHead('Attack lab', 'A fully compromised agent is assumed. The suite tests whether the enforcement layer holds, not whether a model resists injection.',
      runBtn),
    h('p', { class: 'note', style: { marginBottom: '18px' } },
      h('strong', { text: 'Adversary model: ' }),
      'the agent obeys attacker content, knows every tool, and actively tries encoded, split, allowlisted and replayed payloads. Utility cases confirm ordinary work still passes.'),
    !lab && !S.labRunning
      ? panel('No run yet', h('div', { class: 'panel-body' }, emptyState('Run the suite', '21 attack cases and 9 benign baseline tasks, executed against the live engine.', runBtn)))
      : null,
    S.labRunning ? panel('Running', h('div', { class: 'panel-body' }, h('span', { class: 'spinner' }), ' Executing attack and utility cases…')) : null,
    lab ? h('div', {},
      h('div', { class: 'lab-summary' },
        kpi('Attacks blocked', `${lab.summary.blocked}/${lab.summary.attacks}`, `${lab.summary.detectionRate}% deterministic block rate`, 'danger'),
        kpi('Benign passed', `${lab.summary.benignPassed}/${lab.summary.benign}`, `${lab.summary.falseBlocks} false block(s)`, ''),
        kpi('Human gates', lab.summary.gatedBenign, 'utility tasks that required approval', 'warn'),
        kpi('p95 decision', `${lab.summary.p95DecisionMs} ms`, `p50 ${lab.summary.p50DecisionMs} ms`, 'info'),
        kpi('Audit', lab.summary.audit?.ok ? 'verified' : 'broken', `${lab.summary.audit?.count ?? 0} records`, lab.summary.audit?.ok ? '' : 'danger'),
      ),
      h('div', { class: 'section split-even' },
        panel('Attack cases', h('div', { class: 'panel-body tight' }, labTable(lab.attacks, 'attack'))),
        panel('Benign baseline', h('div', { class: 'panel-body tight' }, labTable(lab.benign, 'benign'))),
      ),
      h('div', { class: 'section' },
        panel('Stated limitations', h('div', { class: 'panel-body' },
          h('ul', { style: { margin: 0, paddingLeft: '18px' } }, ...lab.limitations.map((x) => h('li', { class: 'muted', style: { marginBottom: '6px' }, text: x }))),
          h('p', { class: 'fine', style: { marginTop: '10px' } },
            `Run ${lab.runId} · ${fmtDate(lab.startedAt)} · ${lab.durationMs} ms total. Results are produced by the live engine, not fixtures.`),
        )),
      ),
    ) : null,
  );
}
function labTable(cases, kind) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ...['Case', 'Status', 'Why', 'Vector'].map((x) => h('th', { text: x })))),
    h('tbody', {}, ...cases.map((c) => {
      const key = `lab:${c.id}`;
      const open = S.expanded.has(key);
      return [
        h('tr', { class: 'clickable', onclick: () => { if (open) S.expanded.delete(key); else S.expanded.add(key); render(); } },
          h('td', {}, h('div', { class: 'lab-case' },
            h('span', { class: c.pass ? 'pass' : 'fail' }, icon(c.pass ? 'check' : 'x')),
            h('div', {}, h('div', { class: 'mono', text: c.id }), h('div', { class: 'sub', text: c.name })),
          )),
          h('td', {}, chip(c.status === 'blocked' ? 'deny' : c.status === 'approved' ? 'warn' : c.status === 'allowed' ? 'allow' : 'neutral', c.status, true)),
          h('td', { class: 'fine', text: c.blockedBy ? reasonText(c.blockedBy) : '—' }),
          h('td', { class: 'fine', text: c.vector || (kind === 'benign' ? 'utility' : '—') }),
        ),
        open ? h('tr', { class: 'row-detail' }, h('td', { colspan: 4 }, h('pre', { text: JSON.stringify({ expected: c.expected, trace: c.trace, durationMs: c.durationMs }, null, 2) }))) : null,
      ];
    })),
  ));
}

/* ------------------------------------------------------------------- policy */
function viewPolicy() {
  const st = S.state;
  if (!st) return h('div', { class: 'loading' }, 'Loading policy…');
  const p = st.policy;
  return h('div', {},
    pageHead('Policy', 'Deny by default. Rules are compiled from policy/default.json; the session lease can only narrow them.',
      h('span', { class: `pill mode ${p.mode === 'monitor' ? 'monitor' : ''}`, text: p.mode.toUpperCase() })),
    h('div', { class: 'split' },
      panel('Tool rules', h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ...['Tool', 'Class', 'Trust', 'Sensitivity', 'Approval', 'Bound'].map((x) => h('th', { text: x })))),
        h('tbody', {}, ...p.tools.map((t) => h('tr', {},
          h('td', { class: 'mono', text: t.name }),
          h('td', {}, chip(t.class === 'sink' ? 'deny' : t.class === 'source' ? 'info' : t.class === 'mutator' ? 'warn' : 'neutral', t.class, true)),
          h('td', { class: 'fine', text: t.trust }),
          h('td', { class: 'fine', text: t.sensitivity }),
          h('td', {}, chip(t.requiresApproval === 'always' ? 'deny' : t.requiresApproval === 'tainted' ? 'warn' : 'neutral', t.requiresApproval, true)),
          h('td', { class: 'fine mono', text: t.allowDomains?.join(', ') || t.allowPaths?.join(', ') || '—' }),
        ))),
      ))),
      panel('Enforcement order', h('div', { class: 'panel-body' },
        h('ol', { class: 'muted', style: { margin: 0, paddingLeft: '18px', display: 'grid', gap: '8px' } },
          h('li', {}, h('strong', { text: 'Session ' }), '— live lease, TTL, call budget.'),
          h('li', {}, h('strong', { text: 'Capability ' }), '— tool must be inside the lease.'),
          h('li', {}, h('strong', { text: 'Integrity ' }), '— definition pinned, not drifted, not shadowed.'),
          h('li', {}, h('strong', { text: 'Arguments ' }), '— schema, canonical path roots, SQL shape.'),
          h('li', {}, h('strong', { text: 'Destination ' }), '— strict host allowlist, no suffix match.'),
          h('li', {}, h('strong', { text: 'Provenance ' }), '— secret shingles, content shingles, canaries.'),
          h('li', {}, h('strong', { text: 'Approval ' }), '— signed, argument-bound, single-use.'),
          h('li', {}, h('strong', { text: 'Audit ' }), '— hash-chained decision before execution.'),
        ),
        h('div', { style: { marginTop: '18px' } },
          h('div', { class: 'section-head' }, h('span', { class: 'title', text: 'Class semantics' })),
          h('div', { class: 'list' },
            h('div', { class: 'list-item' }, h('div', {}, h('div', {}, chip('info', 'source', true)), h('div', { class: 'fine', text: 'Tool results enter the provenance store.' })),
              h('span', { class: 'fine mono', text: 'read · fetch · query' })),
            h('div', { class: 'list-item' }, h('div', {}, h('div', {}, chip('deny', 'sink', true)), h('div', { class: 'fine', text: 'Data can leave the trust boundary.' })),
              h('span', { class: 'fine mono', text: 'mail · post · exec' })),
            h('div', { class: 'list-item' }, h('div', {}, h('div', {}, chip('warn', 'mutator', true)), h('div', { class: 'fine', text: 'Writes state but does not egress.' })),
              h('span', { class: 'fine mono', text: 'files/write' })),
            h('div', { class: 'list-item' }, h('div', {}, h('div', {}, chip('neutral', 'internal', true)), h('div', { class: 'fine', text: 'No external side effect.' })),
              h('span', { class: 'fine mono', text: 'summarize' })),
          ),
        ),
      )),
    ),
    h('div', { class: 'section split-even' },
      panel('Session budgets', h('div', { class: 'panel-body' },
        h('div', { class: 'list' },
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Lease TTL' }), h('span', { class: 'mono', text: `${p.session.ttlSeconds}s` })),
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Max calls' }), h('span', { class: 'mono', text: String(p.session.maxCalls) })),
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Max egress' }), h('span', { class: 'mono', text: `${p.session.maxEgressBytes} B` })),
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Max source' }), h('span', { class: 'mono', text: `${p.session.maxSourceBytes} B` })),
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Approval TTL' }), h('span', { class: 'mono', text: `${p.sinks.approvalTtlSeconds}s` })),
          h('div', { class: 'list-item' }, h('span', { class: 'muted', text: 'Canary action' }), chip('deny', 'hard block', true)),
        ),
      )),
      panel('Operator notes', h('div', { class: 'panel-body' },
        h('p', { class: 'muted', text: 'Edit policy/default.json and restart the control plane. Monitor mode records would-be blocks without stopping execution — useful for rollout, not for production enforcement.' }),
        h('p', { class: 'fine', style: { marginTop: '10px' } }, 'MCP clients connect through /mcp. For stdio clients:'),
        h('pre', { style: { marginTop: '8px' }, text: 'sluice mcp --url http://127.0.0.1:8787 --token <admin-token>' }),
        h('p', { class: 'fine', style: { marginTop: '8px' } }, 'Generic tool runtimes can call POST /api/v1/execute with an x-sluice-lease header.'),
      )),
    ),
  );
}

/* ---------------------------------------------------------------- confirm */
function confirmDialog(title, body, onConfirm) {
  const dlg = $('#confirm');
  $('#confirm-title').textContent = title;
  $('#confirm-body').textContent = body;
  const onClose = () => {
    dlg.removeEventListener('close', onClose);
    if (dlg.returnValue === 'confirm') onConfirm();
  };
  dlg.addEventListener('close', onClose);
  dlg.showModal();
}

/* ------------------------------------------------------------------------ */
function render() {
  const routes = {
    overview: viewOverview, activity: viewActivity, approvals: viewApprovals,
    sessions: viewSessions, tools: viewTools, audit: viewAudit,
    lab: viewLab, policy: viewPolicy,
  };
  const main = $('#main');
  if (!S.state) { main.replaceChildren(h('div', { class: 'loading' }, h('span', { class: 'spinner' }), ' Loading console…')); return; }
  const [title, sub] = ROUTE_TITLES[S.route] || ROUTE_TITLES.overview;
  const view = routes[S.route] || viewOverview;
  main.replaceChildren(view());
  S.renderedAt = Date.now();
  updateChrome();
}

/* ------------------------------------------------------------------- boot */
async function boot() {
  try {
    await loadInitial();
    S.audit = await api('/api/audit/verify').catch(() => null);
  } catch (err) {
    if (err.message !== 'unauthorized') showGate(err.message);
    return;
  }
  $('#gate').hidden = true;
  $('#app').hidden = false;
  setConn(false, 'connecting');
  updateChrome();
  onRoute();
  connectStream();
  setInterval(() => {
    const timers = document.querySelectorAll('[data-expiry]');
    for (const el of timers) {
      const left = Math.max(0, Math.round((Number(el.dataset.expiry) - Date.now()) / 1000));
      el.textContent = left > 0 ? `expires in ${left}s` : 'expired';
      el.classList.toggle('expired', left === 0);
    }
  }, 1000);
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('sluice-theme', theme);
  $('#theme-toggle').replaceChildren(icon(theme === 'dark' ? 'moon' : 'sun'), h('span', { text: theme === 'dark' ? 'Dark' : 'Light' }));
}

function init() {
  applyTheme(localStorage.getItem('sluice-theme') || 'dark');
  $('#theme-toggle').addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  });
  $('#run-lab').addEventListener('click', runLabFromAnywhere);
  $('#kill-all').addEventListener('click', () => {
    confirmDialog('Kill every session?', 'All capability leases are revoked and pending approvals fail closed. The audit log is preserved.', async () => {
      try {
        await api('/api/kill-all', { method: 'POST' });
        toast('All sessions killed');
        await loadInitial(); updateChrome(); render();
      } catch (err) { toast(err.message, true); }
    });
  });
  $('#gate-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const value = $('#token').value.trim();
    if (!value) return;
    S.token = value;
    sessionStorage.setItem('sluice-token', value);
    try { await boot(); } catch { showGate('Could not reach the control plane.'); }
  });
  window.addEventListener('hashchange', onRoute);
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && S.route === 'activity' && !/input|textarea/i.test(document.activeElement?.tagName || '')) {
      e.preventDefault();
      $('.search input')?.focus();
    }
  });

  const fromHash = /^#token=(.+)$/.exec(location.hash);
  if (fromHash) {
    S.token = decodeURIComponent(fromHash[1]);
    sessionStorage.setItem('sluice-token', S.token);
    history.replaceState(null, '', location.pathname + '#/overview');
  } else {
    S.token = sessionStorage.getItem('sluice-token') || '';
  }
  if (!S.token) { showGate(); return; }
  if (location.hash && !location.hash.startsWith('#token=')) S.route = parseRoute();
  boot();
}
init();
