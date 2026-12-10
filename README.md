# free-worker

A dependency-free Node HTTP worker for card-free free hosting.

- `GET /health` — liveness, no auth
- `POST /run` — `Authorization: Bearer $WORKER_TOKEN`
  - `{"op":"echo","payload":{...}}`
  - `{"op":"time"}`
  - `{"op":"sysinfo"}`
  - `{"op":"fetch","url":"https://...","method":"GET","headers":{},"body":null,"timeout_ms":15000}`

Deploy on any Node 18+ host: `npm start`. Port comes from `$PORT`, node name from `$NODE_ID`, bearer token from `$WORKER_TOKEN`.
