// free-worker — Fermyon Cloud (Spin / Wasm) variant.
//
// GET  /health   liveness + runtime facts (no auth)
// POST /run      {op: "echo"|"time"|"sysinfo"|"fetch"}  (Authorization: Bearer <WORKER_TOKEN>)
// GET  /         short help
//
// Auth: the component holds only sha256(WORKER_TOKEN) as TOKEN_SHA256 and compares
// the hash of the presented bearer token. The plaintext token is never stored here.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spin_sdk::http::{send, IntoResponse, Method, Request, Response, ResponseBuilder};
use spin_sdk::http_component;
use std::time::{SystemTime, UNIX_EPOCH};

const TOKEN_SHA256: &str = "1c6a12adaaba12efea033c6c06e7c9219fce7c59064623621b2ca4cd5e6f1463";
const NODE_ID: &str = "fermyon-spin-1";

fn now_iso() -> String {
    // seconds since epoch -> simple RFC3339-ish stamp (no external crate)
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // civil-from-days
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, mi, s)
}

fn hex_sha256(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn json_response(status: u16, value: &Value) -> Response {
    let body = value.to_string();
    ResponseBuilder::new(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-headers", "authorization,content-type")
        .header("access-control-allow-methods", "GET,POST,OPTIONS")
        .body(body)
        .build()
}

fn auth_ok(req: &Request) -> bool {
    let raw = match req.header("authorization").and_then(|v| v.as_str()) {
        Some(v) => v.trim().to_string(),
        None => return false,
    };
    let (scheme, token) = match raw.split_once(' ') {
        Some(p) => p,
        None => return false,
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let token = token.trim();
    if token.is_empty() {
        return false;
    }
    hex_sha256(token) == TOKEN_SHA256
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.splitn(2, "://").nth(1)?;
    let auth_host = rest.split(['/', '?', '#']).next()?;
    let host_port = auth_host.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[').to_string()
    } else {
        host_port.split(':').next()?.to_string()
    };
    Some(host.to_lowercase())
}

fn is_private_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
        return true;
    }
    if host == "::1" || host.is_empty() {
        return true;
    }
    let parts: Vec<u8> = host.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    let (a, b) = (parts[0], parts[1]);
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

async fn op_fetch(body: &Value) -> Value {
    let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
    if url.is_empty() {
        return json!({"ok": false, "error": "missing_url"});
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return json!({"ok": false, "error": "bad_scheme"});
    }
    if let Some(h) = host_of(url) {
        if is_private_host(&h) {
            return json!({"ok": false, "error": "blocked_host"});
        }
    }
    let method = body
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_uppercase();
    let mut builder = match method.as_str() {
        "POST" => Request::post(url, body.get("body").map(|b| b.to_string()).unwrap_or_default()),
        "PUT" => Request::put(url, body.get("body").map(|b| b.to_string()).unwrap_or_default()),
        "DELETE" => Request::delete(url),
        _ => Request::get(url),
    };
    if let Some(headers) = body.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            let s = v.as_str().map(|x| x.to_string()).unwrap_or_else(|| v.to_string());
            builder.header(k.clone(), s);
        }
    }
    let has_ua = body
        .get("headers")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().any(|k| k.eq_ignore_ascii_case("user-agent")))
        .unwrap_or(false);
    if !has_ua {
        builder.header("user-agent", "free-worker/1.0 (+fermyon)");
    }
    let request = builder.build();
    let started = SystemTime::now();
    let sent: Result<Response, _> = send(request).await;
    match sent {
        Ok(resp) => {
            let status: u16 = (*resp.status()).into();
            let ctype = resp
                .header("content-type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let text = String::from_utf8_lossy(resp.body()).to_string();
            let latency = started
                .elapsed()
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let truncated = if text.len() > 200_000 {
                format!("{}…[truncated]", &text[..200_000])
            } else {
                text
            };
            json!({
                "ok": (200..400).contains(&status),
                "status": status,
                "latency_ms": latency,
                "content_type": ctype,
                "body": truncated,
            })
        }
        Err(e) => json!({"ok": false, "error": format!("{:?}", e)}),
    }
}

#[http_component]
async fn handle(req: Request) -> anyhow::Result<impl IntoResponse> {
    let path = req.path().trim_end_matches('/').to_string();
    let path = if path.is_empty() { "/".to_string() } else { path };

    if *req.method() == Method::Options {
        return Ok(json_response(200, &json!({"ok": true})));
    }

    if path == "/health" || path == "/" {
        let mut info = json!({
            "ok": true,
            "node": NODE_ID,
            "kind": "compute",
            "platform": "fermyon-cloud",
            "runtime": "spin-wasm32-wasip1",
            "auth": "sha256",
            "ts": now_iso(),
        });
        if path == "/" {
            info["help"] = json!(
                "GET /health · POST /run {op:echo|time|sysinfo|fetch} with Authorization: Bearer <token>"
            );
        }
        return Ok(json_response(200, &info));
    }

    if path == "/run" {
        if *req.method() != Method::Post {
            return Ok(json_response(405, &json!({"ok": false, "error": "use_post"})));
        }
        if !auth_ok(&req) {
            return Ok(json_response(401, &json!({"ok": false, "error": "unauthorized"})));
        }
        let body: Value = match serde_json::from_slice(req.body()) {
            Ok(v) => v,
            Err(_) => json!({}),
        };
        let op = body.get("op").and_then(|v| v.as_str()).unwrap_or("echo");
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let base = json!({"ok": true, "op": op, "node": NODE_ID, "ts": now_iso()});

        let mut out = base;
        match op {
            "echo" => {
                out["echo"] = body.get("payload").cloned().unwrap_or(Value::Null);
            }
            "time" => {
                out["epoch"] = json!(epoch);
                out["iso"] = json!(now_iso());
            }
            "sysinfo" => {
                out["runtime"] = json!("spin-wasm32-wasip1");
                out["engine"] = json!("fermyon-cloud");
                out["arch"] = json!(std::env::consts::ARCH);
            }
            "fetch" => {
                let fetched = op_fetch(&body).await;
                if let (Some(obj), Some(f)) = (out.as_object_mut(), fetched.as_object()) {
                    for (k, v) in f {
                        obj.insert(k.clone(), v.clone());
                    }
                }
            }
            _ => {
                out["ok"] = json!(false);
                out["error"] = json!("unknown_op");
                return Ok(json_response(400, &out));
            }
        }
        return Ok(json_response(200, &out));
    }

    Ok(json_response(404, &json!({"ok": false, "error": "not_found"})))
}
