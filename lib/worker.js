'use strict';
/*
 * Shared worker core for the Vercel serverless variant.
 * Same contract as server.js:
 *   GET  /health            -> liveness + runtime facts (no auth)
 *   POST /run               -> { op: "echo" | "time" | "sysinfo" | "fetch" } (Bearer auth)
 *   GET  /                  -> short help
 */
const os = require('os');
const crypto = require('crypto');

const TOKEN = process.env.WORKER_TOKEN || '';
const TOKEN_SHA256 = (process.env.TOKEN_SHA256 || '').toLowerCase().trim();
const NODE_ID = process.env.NODE_ID || 'vercel-worker-1';
const START = Date.now();

function base(res) {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-headers', 'authorization,content-type');
  res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
  res.setHeader('cache-control', 'no-store');
}

function send(res, code, obj) {
  base(res);
  res.status(code).json(obj);
}

function isPrivateHost(host) {
  const h = String(host).toLowerCase();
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
      redirect: 'manual',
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
    return h === TOKEN_SHA256;
  }
  return false;
}

function health(res) {
  return send(res, 200, {
    ok: true,
    node: NODE_ID,
    kind: 'compute',
    runtime: 'node-' + process.version,
    host: 'vercel',
    region: process.env.VERCEL_REGION || '',
    uptime_s: Math.round((Date.now() - START) / 1000),
    served: 0,
    auth: TOKEN || TOKEN_SHA256 ? 'on' : 'off',
    ts: new Date().toISOString(),
  });
}

async function run(req, res) {
  if (!authOk(req)) return send(res, 401, { ok: false, error: 'unauthorized' });
  const body = req.body && typeof req.body === 'object' ? req.body : {};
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
        pid: process.pid, platform: process.platform, arch: process.arch,
        node_version: process.version, cpus: os.cpus().length,
        mem_total_mb: Math.round(os.totalmem() / 1048576),
        mem_free_mb: Math.round(os.freemem() / 1048576),
        load1: os.loadavg()[0],
        region: process.env.VERCEL_REGION || '',
      });
    case 'fetch':
      return send(res, 200, { ok: true, op, node: NODE_ID, result: await opFetch(body) });
    default:
      return send(res, 400, { ok: false, error: 'unknown_op', ops: ['echo', 'time', 'sysinfo', 'fetch'] });
  }
}

function help(res) {
  return send(res, 200, {
    ok: true, node: NODE_ID, host: 'vercel',
    endpoints: { health: 'GET /health', run: 'POST /run (Bearer)' },
    ops: ['echo', 'time', 'sysinfo', 'fetch'],
  });
}

module.exports = { send, health, run, help };
