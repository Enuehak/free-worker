'use strict';
/*
 * free-worker — alwaysdata node (Node.js site, path-mounted at /worker).
 *
 * alwaysdata runs this as a site command and proxies HTTP to it on ::$PORT.
 * The mount path may or may not be stripped by the proxy, so every route is
 * matched with an optional leading /worker.
 *
 *   GET  /health   (or /worker/health)  -> liveness + runtime facts (no auth)
 *   POST /run      (or /worker/run)     -> { op } (Bearer auth)
 *   GET  /         (or /worker/)        -> short help
 *
 * Auth: Bearer token compared as SHA-256 against $TOKEN_SHA256 (the plain token
 * is never stored here), or plain $WORKER_TOKEN when set.
 * Ops: echo, time, sysinfo, fetch.
 */
const http = require('http');
const os = require('os');
const crypto = require('crypto');

const TOKEN = process.env.WORKER_TOKEN || '';
const TOKEN_SHA256 = (process.env.TOKEN_SHA256 || '').toLowerCase().trim();
const NODE_ID = process.env.NODE_ID || 'alwaysdata-node-01';
const PORT = Number(process.env.PORT || 8100);
const START = Date.now();
let served = 0;
let failed = 0;

function send(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization,content-type',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  });
  res.end(body);
}

function isPrivateHost(host) {
  const h = String(host).toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

async function opFetch(args) {
  const raw = String(args.url || '');
  let u;
  try { u = new URL(raw); } catch { return { ok: false, error: 'bad_url' }; }
  if (!/^https?:$/.test(u.protocol)) return { ok: false, error: 'bad_scheme' };
  if (isPrivateHost(u.hostname)) return { ok: false, error: 'blocked_host' };
  const timeout = Math.min(Math.max(Number(args.timeout_ms) || 15000, 1000), 30000);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeout);
  const t0 = Date.now();
  try {
    const r = await fetch(u.toString(), {
      method: String(args.method || 'GET').toUpperCase(),
      headers: args.headers && typeof args.headers === 'object' ? args.headers : {},
      body: args.body == null ? undefined : (typeof args.body === 'string' ? args.body : JSON.stringify(args.body)),
      signal: ac.signal,
      redirect: 'manual', // SSRF: report the 3xx, never follow it (same rule as server.js)
    });
    const text = await r.text();
    return {
      ok: r.ok,
      status: r.status,
      latency_ms: Date.now() - t0,
      content_type: r.headers.get('content-type') || '',
      body: text.length > 200000 ? text.slice(0, 200000) + '…[truncated]' : text,
    };
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e), latency_ms: Date.now() - t0 };
  } finally {
    clearTimeout(timer);
  }
}

function authOk(req) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return false;
  const given = auth.slice(7);
  if (TOKEN && given === TOKEN) return true;
  if (TOKEN_SHA256) {
    const h = crypto.createHash('sha256').update(given).digest('hex');
    return h.length === TOKEN_SHA256.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(TOKEN_SHA256));
  }
  return false;
}

function uptimeS() {
  return Math.round((Date.now() - START) / 1000);
}

async function handler(req, res) {
  const u = new URL(req.url || '/', 'http://x');
  const path = u.pathname.replace(/^\/worker(?=\/|$)/, '') || '/';

  if (req.method === 'OPTIONS') {
    served++;
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'authorization,content-type',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-max-age': '86400',
    });
    return res.end();
  }

  if (req.method === 'GET' && (path === '/health' || path === '/healthz')) {
    served++;
    return send(res, 200, {
      ok: true,
      node: NODE_ID,
      kind: 'compute',
      provider: 'alwaysdata',
      runtime: 'node-' + process.version,
      running_as: 'alwaysdata-node-site',
      uptime_s: uptimeS(),
      served,
      failed,
      mem_rss_mb: Math.round(process.memoryUsage().rss / 1048576),
      auth: TOKEN_SHA256 ? 'sha256' : (TOKEN ? 'plain' : 'off'),
      ts: new Date().toISOString(),
    });
  }

  if (req.method === 'POST' && path === '/run') {
    let raw = '';
    await new Promise((resolve) => {
      req.on('data', (c) => { raw += c; if (raw.length > 1_000_000) req.destroy(); });
      req.on('end', resolve);
      req.on('error', resolve);
    });
    if (!authOk(req)) {
      failed++;
      return send(res, 401, { ok: false, error: 'unauthorized' });
    }
    let body = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch { return send(res, 400, { ok: false, error: 'bad_json' }); }
    const op = String(body.op || 'echo');
    served++;
    switch (op) {
      case 'echo':
        return send(res, 200, { ok: true, op, node: NODE_ID, echo: body.payload ?? null, ts: new Date().toISOString() });
      case 'time':
        return send(res, 200, { ok: true, op, node: NODE_ID, epoch: Date.now(), iso: new Date().toISOString() });
      case 'sysinfo':
        return send(res, 200, {
          ok: true, op, node: NODE_ID,
          uptime_s: uptimeS(), served, failed,
          pid: process.pid, platform: process.platform, arch: process.arch,
          node_version: process.version, cpus: os.cpus().length,
          mem_total_mb: Math.round(os.totalmem() / 1048576),
          mem_free_mb: Math.round(os.freemem() / 1048576),
          mem_rss_mb: Math.round(process.memoryUsage().rss / 1048576),
          load1: os.loadavg()[0],
          host: os.hostname(),
        });
      case 'fetch':
        return send(res, 200, { ok: true, op, node: NODE_ID, result: await opFetch(body) });
      default:
        return send(res, 400, { ok: false, error: 'unknown_op', ops: ['echo', 'time', 'sysinfo', 'fetch'] });
    }
  }

  served++;
  return send(res, 200, {
    ok: true,
    node: NODE_ID,
    provider: 'alwaysdata',
    endpoints: { health: 'GET /worker/health', run: 'POST /worker/run (Bearer)' },
    ops: ['echo', 'time', 'sysinfo', 'fetch'],
  });
}

const server = http.createServer((req, res) => {
  handler(req, res).catch((e) => {
    failed++;
    try { send(res, 500, { ok: false, error: String((e && e.message) || e) }); } catch (_) { /* ignore */ }
  });
});

server.listen(PORT, '::', () => {
  console.error(`[free-worker] ${NODE_ID} listening on [::]:${PORT} auth=${TOKEN_SHA256 ? 'sha256' : (TOKEN ? 'plain' : 'off')}`);
});
