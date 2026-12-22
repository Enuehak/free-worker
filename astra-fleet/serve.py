#!/usr/bin/env python3
"""HTTP health shim + astra-fleet worker runner for PaaS web services (Render / Railway).

The astra-fleet worker agent is HTTPS pull-only and never listens for jobs.
Free PaaS web services (e.g. Render Free) require a process bound to $PORT that
answers a health check, so this shim serves a tiny unauthenticated read-only
/health endpoint and runs the unmodified worker_agent in the same process.
No job execution or token is exposed over HTTP.
"""
import http.server
import json
import os
import socketserver
import sys
import threading
import time

import worker_agent

START = time.time()


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/health", "/healthz"):
            self._send(200, {
                "ok": True,
                "node": os.environ.get("NODE_NAME", ""),
                "kind": "astra-fleet-worker",
                "runtime": "python-3.12",
                "version": worker_agent.VERSION,
                "uptime_s": int(time.time() - START),
            })
        else:
            self._send(404, {"ok": False, "error": "not_found"})

    def do_POST(self):  # noqa: N802
        self._send(405, {"ok": False, "error": "method_not_allowed"})

    def log_message(self, *args):  # keep logs quiet
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    port = int(os.environ.get("PORT", "8080"))
    srv = Server(("0.0.0.0", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sys.stderr.write("[serve] health server on :%d — starting astra-fleet worker\n" % port)
    sys.stderr.flush()
    return worker_agent.main([])


if __name__ == "__main__":
    sys.exit(main())
