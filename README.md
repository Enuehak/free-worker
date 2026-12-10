# free-worker

A dependency-free Node HTTP worker for card-free free hosting.

- `GET /health` — liveness, no auth
- `POST /run` — `Authorization: Bearer $WORKER_TOKEN`
  - `{"op":"echo","payload":{...}}`
  - `{"op":"time"}`
  - `{"op":"sysinfo"}`
  - `{"op":"fetch","url":"https://...","method":"GET","headers":{},"body":null,"timeout_ms":15000}`
    The `server.js`, Vercel, and Netlify handlers do not follow redirects. For a redirect response, `result.status` is the original 3xx and `result.ok` is `false`.

Deploy on any Node 18+ host: `npm start`. Port comes from `$PORT`, node name from `$NODE_ID`, bearer token from `$WORKER_TOKEN` (or store only its SHA-256 in `$TOKEN_SHA256`).

## Deploy targets

| Host | How |
|---|---|
| Render | `render.yaml` (free web service, health check `/health`) |
| Netlify | `netlify.toml` + `netlify/functions/worker.js` |
| Vercel (Hobby) | `api/` serverless functions + `vercel.json` rewrites — no build step |
| Docker / any VPS | `Dockerfile` |

### Vercel

`api/health.js`, `api/run.js`, `api/index.js` share `lib/worker.js`; `vercel.json` rewrites `/health`, `/healthz` and `/run` onto them. Set `NODE_ID` and `TOKEN_SHA256` (recommended) or `WORKER_TOKEN` in Project → Settings → Environment Variables, then redeploy. No build command, no framework preset.
