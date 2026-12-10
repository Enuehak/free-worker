'use strict';
/*
 * free-worker — a tiny multi-host worker runtime.
 * Deploy targets: Render / Koyeb / Fly-less PaaS / any Node 18+ host / LXI PHP fallback.
 *
 * GET  /health            -> liveness + runtime facts (no auth)
 * POST /run               -> { op: "echo" | "fetch" | "time" | "sysinfo" } (Bearer auth)
 * GET  /                  -> short help
 */
const http = require('http');
const os = require('os');

const TOKEN = process.env.WORKER_TOKEN || '';
const TOKEN_SHA256 = (process.env.TOKEN_SHA256 || '').toLowerCase().trim();
const NODE_ID = process.env.NODE_ID || 'free-worker-1';
const PORT = process.env.PORT || 8080;
const START = Date.now();
let served = 0;

function send(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization,content-type',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  });
  res.end(body);
}

function unauthorized(res) {
  send(res, 401, { ok: false, error: 'unauthorized' });
}

function isPrivateHost(host) {
  const h = host.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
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
      method: (args.method || 'GET').toUpperCase(),
      headers: args.headers || {},
      body: args.body == null ? undefined : (typeof args.body === 'string' ? args.body : JSON.stringify(args.body)),
      signal: ac.signal,
      redirect: 'follow',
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
    return { ok: false, error: String(e && e.message || e), latency_ms: Date.now() - t0 };
  } finally {
    clearTimeout(timer);
  }
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 1_000_000) { reject(new Error('too_large')); req.destroy(); }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { reject(new Error('bad_json')); }
    });
    req.on('error', reject);
  });
}

function authOk(req) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return false;
  const given = auth.slice(7);
  if (TOKEN && given === TOKEN) return true;
  if (TOKEN_SHA256) {
    const h = require('crypto').createHash('sha256').update(given).digest('hex');
    return h === TOKEN_SHA256;
  }
  return false;
}

async function handleRun(req, res) {
  if (!authOk(req)) return unauthorized(res);
  let body;
  try { body = await readJson(req); } catch (e) { return send(res, 400, { ok: false, error: String(e.message) }); }
  const op = body.op || 'echo';
  switch (op) {
    case 'echo':
      return send(res, 200, { ok: true, op, node: NODE_ID, echo: body.payload ?? null, ts: new Date().toISOString() });
    case 'time':
      return send(res, 200, { ok: true, op, node: NODE_ID, epoch: Date.now(), iso: new Date().toISOString() });
    case 'sysinfo':
      return send(res, 200, {
        ok: true, op, node: NODE_ID,
        uptime_s: Math.round((Date.now() - START) / 1000),
        served, pid: process.pid, platform: process.platform, arch: process.arch,
        node_version: process.version, cpus: os.cpus().length,
        mem_total_mb: Math.round(os.totalmem() / 1048576),
        mem_free_mb: Math.round(os.freemem() / 1048576),
        load1: os.loadavg()[0],
      });
    case 'fetch':
      return send(res, 200, { ok: true, op, node: NODE_ID, result: await opFetch(body) });
    default:
      return send(res, 400, { ok: false, error: 'unknown_op', ops: ['echo', 'time', 'sysinfo', 'fetch'] });
  }
}

const server = http.createServer(async (req, res) => {
  served++;
  const url = new URL(req.url, 'http://localhost');
  if (served <= 40) console.log(`[${NODE_ID}] ${req.method} ${url.pathname} from ${req.socket.remoteAddress}`);
  if (req.method === 'OPTIONS') return send(res, 204, {});
  if (url.pathname === '/health' || url.pathname === '/healthz') {
    return send(res, 200, {
      ok: true, node: NODE_ID, kind: 'compute', runtime: 'node-' + process.version,
      uptime_s: Math.round((Date.now() - START) / 1000), served,
      ts: new Date().toISOString(),
    });
  }
  if (url.pathname === '/run' && req.method === 'POST') return handleRun(req, res);
  if (url.pathname === '/') {
    return send(res, 200, {
      ok: true, node: NODE_ID,
      endpoints: { health: 'GET /health', run: 'POST /run (Bearer)' },
      ops: ['echo', 'time', 'sysinfo', 'fetch'],
    });
  }
  return send(res, 404, { ok: false, error: 'not_found' });
});

// Some hosts inject their own PORT while their health check probes 8080 (or the
// reverse). Listen on both so either probe finds us.
const PORTS = new Set([Number(process.env.PORT) || 8080, 8080]);
for (const p of PORTS) {
  server.listen(p, () => {
    console.log(`[${NODE_ID}] listening on ${p} (auth ${TOKEN || TOKEN_SHA256 ? 'on' : 'off — set WORKER_TOKEN or TOKEN_SHA256'})`);
  });
}
