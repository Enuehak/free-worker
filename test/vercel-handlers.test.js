'use strict';
// Local smoke test of the Vercel function handlers (mimics Vercel's Node signature).
const health = require('../api/health.js');
const run = require('../api/run.js');
const index = require('../api/index.js');

function mockRes() {
  const r = {
    statusCode: 0, headers: {}, body: null, ended: false,
    setHeader(k, v) { this.headers[k] = v; },
    status(c) { this.statusCode = c; return this; },
    json(o) { this.body = o; this.ended = true; return this; },
    end() { this.ended = true; return this; },
  };
  return r;
}

(async () => {
  let res = mockRes();
  health({ method: 'GET', headers: {} }, res);
  console.log('GET /health  ->', res.statusCode, JSON.stringify(res.body));

  res = mockRes();
  index({ method: 'GET', headers: {} }, res);
  console.log('GET /        ->', res.statusCode, JSON.stringify(res.body));

  res = mockRes();
  await run({ method: 'POST', headers: {}, body: { op: 'echo', payload: 'hi' } }, res);
  console.log('POST /run no-auth ->', res.statusCode, JSON.stringify(res.body));

  res = mockRes();
  await run({ method: 'POST', headers: { authorization: 'Bearer wrong-token' }, body: { op: 'sysinfo' } }, res);
  console.log('POST /run bad-token ->', res.statusCode, JSON.stringify(res.body));

  const tok = process.env.WORKER_TOKEN;
  if (!tok) { console.log('WORKER_TOKEN not set in this shell: skipping authed calls'); return; }
  res = mockRes();
  await run({ method: 'POST', headers: { authorization: 'Bearer ' + tok }, body: { op: 'sysinfo' } }, res);
  console.log('POST /run auth sysinfo ->', res.statusCode, JSON.stringify(res.body).slice(0, 300));

  res = mockRes();
  await run({ method: 'POST', headers: { authorization: 'Bearer ' + tok }, body: { op: 'fetch', url: 'http://169.254.169.254/latest/meta-data/' } }, res);
  console.log('POST /run fetch private ->', res.statusCode, JSON.stringify(res.body));

  res = mockRes();
  await run({ method: 'POST', headers: { authorization: 'Bearer ' + tok }, body: { op: 'fetch', url: 'https://example.com' } }, res);
  console.log('POST /run fetch example.com ->', res.statusCode, JSON.stringify(res.body).slice(0, 200));
})();
