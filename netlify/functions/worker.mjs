// Netlify Functions v2 worker — same contract as server.js
// GET /health (open), POST /run (Bearer), routed by the /* redirect in netlify.toml
import crypto from 'node:crypto';
import os from 'node:os';

const NODE_ID = process.env.NODE_ID || 'netlify-1';
const TOKEN = process.env.WORKER_TOKEN || '';
const TOKEN_SHA256 = (process.env.TOKEN_SHA256 || '').toLowerCase().trim();

const json = (code, obj) =>
  new Response(JSON.stringify(obj), {
    status: code,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'authorization,content-type',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
    },
  });

function authOk(req) {
  const auth = String(req.headers.get('authorization') || '');
  if (!auth.startsWith('Bearer ')) return false;
  const given = auth.slice(7);
  if (TOKEN && given === TOKEN) return true;
  if (TOKEN_SHA256) {
    const h = crypto.createHash('sha256').update(given).digest('hex');
    return h === TOKEN_SHA256;
  }
  return false;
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
  let u;
  try { u = new URL(String(args.url || '')); } catch { return { ok: false, error: 'bad_url' }; }
  if (!/^https?:$/.test(u.protocol)) return { ok: false, error: 'bad_scheme' };
  if (isPrivateHost(u.hostname)) return { ok: false, error: 'blocked_host' };
  const timeout = Math.min(Math.max(Number(args.timeout_ms) || 10000, 1000), 25000);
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
      ok: r.ok, status: r.status, latency_ms: Date.now() - t0,
      content_type: r.headers.get('content-type') || '',
      body: text.length > 150000 ? text.slice(0, 150000) + '…[truncated]' : text,
    };
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e), latency_ms: Date.now() - t0 };
  } finally {
    clearTimeout(timer);
  }
}

export default async (req) => {
  const url = new URL(req.url);
  if (req.method === 'OPTIONS') return json(204, {});

  if (url.pathname === '/health' || url.pathname === '/healthz') {
    return json(200, {
      ok: true, node: NODE_ID, kind: 'compute', runtime: 'node-' + process.version,
      platform: 'netlify-functions', ts: new Date().toISOString(),
    });
  }

  if (url.pathname === '/' && req.method === 'GET') {
    return json(200, {
      ok: true, node: NODE_ID,
      endpoints: { health: 'GET /health', run: 'POST /run (Bearer)' },
      ops: ['echo', 'time', 'sysinfo', 'fetch'],
    });
  }

  if (url.pathname === '/run' && req.method === 'POST') {
    if (!authOk(req)) return json(401, { ok: false, error: 'unauthorized' });
    let body;
    try { body = await req.json(); } catch { return json(400, { ok: false, error: 'bad_json' }); }
    const op = body.op || 'echo';
    switch (op) {
      case 'echo':
        return json(200, { ok: true, op, node: NODE_ID, echo: body.payload ?? null, ts: new Date().toISOString() });
      case 'time':
        return json(200, { ok: true, op, node: NODE_ID, epoch: Date.now(), iso: new Date().toISOString() });
      case 'sysinfo':
        return json(200, {
          ok: true, op, node: NODE_ID, platform: process.platform, arch: process.arch,
          node_version: process.version, cpus: os.cpus().length,
          mem_total_mb: Math.round(os.totalmem() / 1048576), mem_free_mb: Math.round(os.freemem() / 1048576),
          load1: os.loadavg()[0], region: process.env.AWS_REGION || process.env.NETLIFY_REGION || '',
        });
      case 'fetch':
        return json(200, { ok: true, op, node: NODE_ID, result: await opFetch(body) });
      default:
        return json(400, { ok: false, error: 'unknown_op', ops: ['echo', 'time', 'sysinfo', 'fetch'] });
    }
  }

  return json(404, { ok: false, error: 'not_found' });
};

// routed by netlify.toml redirects (/health, /run)
