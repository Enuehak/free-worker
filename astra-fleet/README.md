# astra-fleet worker on free PaaS (Railway / Render)

Runs the standard `worker_agent.py` (astra-fleet HTTPS pull-only worker: claim →
heartbeat → result, `echo`/`noop`/`light`/`crawl` jobs, no inbound job ports) inside a
PaaS container. `serve.py` only adds a read-only `/health` HTTP shim so web-service
platforms (Render Free, Railway) can probe the container.

## Environment variables

| Name | Purpose |
|---|---|
| `FLEET_WORKER_TOKEN` | Worker bearer token issued by `fleet enroll <node>` + `POST /fleet/v1/enroll` (secret; set in the PaaS dashboard/API only) |
| `NODE_NAME` | Node label shown in `fleet status` (e.g. `railway-1`, `render-1`) |
| `FLEET_WORKER_ID` | Optional; worker id from the enroll response |
| `CAPS` | Job kinds this node accepts (default `light,crawl`) |
| `SLOTS` | Concurrent job slots (default `4`) |
| `PORT` | Health shim port for the PaaS (default `8080`) |
| `FLEET_URL` | Fleet base URL (default `https://jakebot.v6.army`) |

`FLEET_ENROLL_CODE` (one-time, 10 min) is supported for first boot; the container
writes the issued token to `FLEET_TOKEN_FILE` (default `/tmp/astra-fleet/worker.token`).

## Local build

```bash
docker build -t astra-fleet-worker ./astra-fleet
docker run --rm -e FLEET_WORKER_TOKEN=... -e NODE_NAME=local-test -p 8080:8080 astra-fleet-worker
curl -s localhost:8080/health
```
