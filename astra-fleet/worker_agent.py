#!/usr/bin/env python3
"""astra-fleet worker agent — 승범님 본인 서버(jakebot.v6.army) 전용 분신 워커.

설계 원칙
- Python 3.12 표준 라이브러리만 사용하는 단일 파일.
- 인바운드 포트 0개: 리스닝 소켓을 열지 않고 `https://<fleet>/fleet/v1/*` 로만
  HTTPS Pull 한다(claim → heartbeat → result, LLM 은 /fleet/v1/llm 경유).
- API 마스터 키를 갖지 않는다. `fleet enroll <node>` 로 본체에서 발급한 1회용 코드를
  `POST /fleet/v1/enroll` 로 워커 토큰과 교환해 0600 토큰 파일에 저장하고, 이후 모든
  요청은 그 워커 토큰(Bearer)만 사용한다.
- 자동 스캔·무단 전파·무인 가입 기능 없음. 사용자가 직접 실행한 노드에서만 동작한다.

모드
- `--enroll-code <CODE>`: 1회용 코드를 워커 토큰으로 교환해 `--token-file`(0600)에 저장.
  `--enroll-only` 와 함께 쓰면 가입만 하고 종료한다.
- 상시 루프(기본): claim → 작업 핸들러(echo/noop/light/crawl) → heartbeat(기본 30초마다,
  서버가 보내는 cancel[] 즉시 중단) → result(2MB 캡, attempt 펜싱).
- SIGTERM/SIGINT 우아한 종료, 지수 백오프 재연결, 일시 오류에도 프로세스 생존.

지원 작업(kind)
- `echo`: payload 를 그대로 되돌려준다. E2E 스모크용.
- `noop`: `{ok: true, noop: true}`. E2E 스모크용.
- `light`: 공개 URL HTTP GET + 상태/문구/JSON 검사, 또는 텍스트 요약(LLM).
  payload: `{url?, expect_status?, contains?, json_path?, json_equals?, text?, prompt?,
             summarize?, task?='fast', timeout_s?, delay_s?}`
- `crawl`: 공개 URL HTML 메타데이터 추출(`title`, `description`, `og:*`, `canonical`,
  `links`, `text_preview`). payload: `{url, max_links?, max_bytes?, timeout_s?, delay_s?}`
- `delay_s`(0~60초): smoke/cancel 테스트용 지연. 취소 통지·종료 신호에 즉시 반응한다.

안전 제한(SSRF 방어)
- `crawl`/`light` 가 요청하는 외부 URL 은 http/https 만 허용하고, 호스트를 실제로
  해석(resolve)한 뒤 사설/루프백/링크로컬/멀티캐스트/미지정 IP
  (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1` 등)를
  차단한다. 리다이렉트도 매 홉마다 같은 검사를 다시 한다. 검증한 IP로 직접 연결한다.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable, Optional

try:  # Python 3.12 http.client
    import http.client as http_client
except ImportError:  # pragma: no cover
    import http.client as http_client  # type: ignore

VERSION = "1.0.0"

DEFAULT_FLEET_URL = "https://jakebot.v6.army"
DEFAULT_TOKEN_FILE = os.path.join("~", ".astra-fleet", "worker.token")
DEFAULT_CAPS = "light,crawl"
DEFAULT_SLOTS = 4
DEFAULT_HEARTBEAT_S = 30.0
DEFAULT_POLL_S = 2.0
DEFAULT_HTTP_TIMEOUT = 15.0
DEFAULT_LLM_TIMEOUT = 180.0
DEFAULT_BACKOFF_BASE = 1.0
DEFAULT_MAX_BACKOFF = 30.0
DEFAULT_SHUTDOWN_GRACE = 5.0

#: 서버 `FLEET_MAX_RESULT_BYTES` 기본값과 동일. 결과 JSON(compact UTF-8)은 이 값을 넘을 수 없다.
MAX_RESULT_BYTES = 2 * 1024 * 1024
#: 결과 봉투(job_id/attempt/status 등) 여유분을 남기기 위한 안전 마진.
RESULT_SAFETY_MARGIN = 2048

ALLOWED_TASKS = ("fast", "code", "long_ctx", "judge")
DEFAULT_TASK = "fast"

MAX_FETCH_BYTES = 4 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_DELAY_S = 60.0
MAX_LINKS = 100

#: SSRF 차단 목록(문서용; 실제 판정은 ipaddress 속성 + CGNAT 등으로 수행).
BLOCKED_NETWORKS_DOC = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
)

_CGNAT = ipaddress.ip_network("100.64.0.0/10")

logger = logging.getLogger("fleet-worker")


# ---------------------------------------------------------------------------
# 예외
# ---------------------------------------------------------------------------
class FleetError(Exception):
    """fleet HTTP/네트워크 오류. status=None 이면 연결 실패·타임아웃."""

    def __init__(self, message: str, status: Optional[int] = None,
                 code: Optional[str] = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body


class AuthError(FleetError):
    """401/403 (워커 토큰 거부·회수됨)."""


class ServerError(FleetError):
    """5xx 일시 오류."""


class JobCancelled(Exception):
    """서버 cancel[] 통지 또는 종료 신호로 작업이 중단됨."""


class SSRFBlocked(Exception):
    """허용되지 않은 URL(사설/루프백/링크로컬 IP, 비허용 스킴 등)."""


class NonRetryableError(Exception):
    """재시도해도 소용없는 작업 오류(미지원 kind, 잘못된 payload 등)."""


# ---------------------------------------------------------------------------
# 공통 유틸
# ---------------------------------------------------------------------------
def parse_caps(caps: Any) -> set[str]:
    """'light,crawl' 또는 리스트 → 소문자 토큰 집합."""
    if not caps:
        return set()
    if isinstance(caps, str):
        parts = caps.replace(";", ",").split(",")
    elif isinstance(caps, (list, tuple, set)):
        parts = list(caps)
    else:
        parts = []
    return {str(p).strip().lower() for p in parts if str(p).strip()}


def normalize_fleet_url(url: Optional[str]) -> str:
    """FLEET_URL 정규화: 스킴 보완, 끝 슬래시·/fleet/v1 접미사 제거."""
    u = (url or DEFAULT_FLEET_URL).strip()
    if not u:
        u = DEFAULT_FLEET_URL
    for suffix in ("/fleet/v1", "/fleet"):
        if u.endswith(suffix):
            u = u[: -len(suffix)]
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    return u.rstrip("/")


def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, v))


def _clamp_float(value: Any, low: float, high: float, default: float) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v != v:  # NaN
        return default
    return max(low, min(high, v))


# ---------------------------------------------------------------------------
# SSRF 방어 + 공개 URL fetch
# ---------------------------------------------------------------------------
def is_blocked_ip(ip_str: str) -> bool:
    """사설·루프백·링크로컬·멀티캐스트·예약·미지정 IP 이면 True. 파싱 실패도 차단."""
    try:
        ip = ipaddress.ip_address(str(ip_str).strip().strip("[]").split("%", 1)[0])
    except (ValueError, AttributeError):
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and is_blocked_ip(str(ip.ipv4_mapped)):
            return True
        return bool(ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_multicast
                    or ip.is_reserved or ip.is_unspecified or ip.is_site_local)
    return bool(ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified or ip in _CGNAT)


def validate_public_url(url: str) -> urllib.parse.SplitResult:
    """URL 형식 검사. 허용되지 않으면 SSRFBlocked."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlocked("empty_url")
    raw = url.strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFBlocked("blocked_scheme:%s" % (scheme or "none"))
    if parsed.username or parsed.password:
        raise SSRFBlocked("credentials_in_url")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFBlocked("missing_host")
    if (host == "localhost" or host.endswith(".localhost") or host.endswith(".local")
            or host.endswith(".internal") or host.endswith(".home.arpa")):
        raise SSRFBlocked("blocked_host:%s" % host)
    # IP 리터럴은 DNS 없이도 즉시 차단(예: http://127.0.0.1/, http://[::1]/)
    try:
        ip_literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_literal = None
    if ip_literal is not None and is_blocked_ip(str(ip_literal)):
        raise SSRFBlocked("blocked_ip:%s" % ip_literal)
    try:
        port = parsed.port
    except ValueError as e:
        raise SSRFBlocked("bad_port") from e
    if port is not None and not (1 <= port <= 65535):
        raise SSRFBlocked("bad_port")
    return parsed


def resolve_public_targets(host: str, port: int,
                           resolver: Optional[Callable[..., list]] = None) -> list[tuple]:
    """호스트를 해석해 모든 주소가 공개 IP 인지 검사 후 연결 대상 목록 반환."""
    try:
        infos = (resolver or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SSRFBlocked("dns_resolution_failed:%s" % type(e).__name__) from e
    except OSError as e:
        raise SSRFBlocked("dns_resolution_failed:%s" % type(e).__name__) from e
    targets = []
    for info in infos or []:
        family, socktype, proto, _canon, sockaddr = info[:5]
        ip = sockaddr[0]
        if is_blocked_ip(ip):
            raise SSRFBlocked("blocked_ip:%s" % ip)
        targets.append((family, socktype, proto, sockaddr))
    if not targets:
        raise SSRFBlocked("no_addresses")
    return targets


def _connect_public(host: str, port: int, timeout: float,
                    resolver: Optional[Callable[..., list]] = None) -> socket.socket:
    """검증된 공개 IP 로만 직접 연결한다(DNS 리바인딩 방지)."""
    targets = resolve_public_targets(host, port, resolver=resolver)
    last_err: Optional[BaseException] = None
    for family, socktype, proto, sockaddr in targets:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            last_err = e
            try:
                sock.close()
            except OSError:
                pass
    raise OSError("connect_failed:%s" % (type(last_err).__name__ if last_err else "unknown"))


def _decode_body(body: bytes, content_type: str = "") -> tuple[str, Optional[str]]:
    charset = None
    m = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type or "", re.I)
    if m:
        charset = m.group(1)
    if not charset:
        head = body[:2048].decode("ascii", "ignore")
        m2 = re.search(r"<meta[^>]+charset\s*=\s*[\"']?\s*([A-Za-z0-9._-]+)", head, re.I)
        if m2:
            charset = m2.group(1)
    encodings = [charset] if charset else []
    encodings += ["utf-8", "cp949", "euc-kr", "latin-1"]
    for enc in encodings:
        if not enc:
            continue
        try:
            return body.decode(enc), enc
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", "replace"), "utf-8"


def fetch_url(url: str, *, method: str = "GET", timeout: float = DEFAULT_HTTP_TIMEOUT,
              max_bytes: int = 1024 * 1024, max_redirects: int = MAX_REDIRECTS,
              cancel_event: Optional[threading.Event] = None,
              resolver: Optional[Callable[..., list]] = None) -> dict:
    """공개 URL 을 SSRF 검사를 거쳐 GET 한다. 리다이렉트도 매 홉 검사.

    반환: {url, final_url, status, headers(dict lower), content_type, body(bytes),
           charset, truncated, redirects:[...]}
    """
    url = str(url or "").strip()
    timeout = _clamp_float(timeout, 1.0, 60.0, DEFAULT_HTTP_TIMEOUT)
    max_bytes = _clamp_int(max_bytes, 1024, MAX_FETCH_BYTES, 1024 * 1024)
    redirects: list[dict] = []
    current = url
    for hop in range(0, max_redirects + 1):
        if cancel_event is not None and cancel_event.is_set():
            raise JobCancelled("cancelled_before_fetch")
        parsed = validate_public_url(current)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = path + "?" + parsed.query
        host_header = parsed.netloc.rsplit("@", 1)[-1]

        sock = _connect_public(host, port, timeout, resolver=resolver)
        conn = None
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.settimeout(timeout)
                conn = http_client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            else:
                conn = http_client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock
            conn.putrequest(method.upper(), path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", "astra-fleet-worker/%s" % VERSION)
            conn.putheader("Accept", "*/*")
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("Connection", "close")
            conn.endheaders()
            resp = conn.getresponse()
            status = int(resp.status)
            headers = {k.lower(): v for k, v in resp.getheaders()}
            location = headers.get("location")

            if status in (301, 302, 303, 307, 308) and location and hop < max_redirects:
                redirects.append({"status": status, "from": current,
                                  "to": urllib.parse.urljoin(current, location)})
                try:
                    resp.read(4096)
                except Exception:  # noqa: BLE001
                    pass
                current = urllib.parse.urljoin(current, location)
                continue

            chunks: list[bytes] = []
            total = 0
            truncated = False
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise JobCancelled("cancelled_during_fetch")
                chunk = resp.read(65536)
                if not chunk:
                    break
                remaining = max_bytes - total
                if len(chunk) > remaining:
                    if remaining > 0:
                        chunks.append(chunk[:remaining])
                        total += remaining
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            body = b"".join(chunks)
            ctype = headers.get("content-type", "")
            return {
                "url": url,
                "final_url": current,
                "status": status,
                "headers": headers,
                "content_type": ctype,
                "body": body,
                "charset": None,
                "truncated": truncated,
                "redirects": redirects,
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
            else:
                try:
                    sock.close()
                except Exception:  # noqa: BLE001
                    pass
    raise SSRFBlocked("too_many_redirects")


# ---------------------------------------------------------------------------
# HTML 메타데이터 추출
# ---------------------------------------------------------------------------
class _MetadataParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.in_title = False
        self.meta: dict[str, str] = {}
        self.canonical: Optional[str] = None
        self.links: list[tuple[str, str]] = []
        self._current_href: Optional[str] = None
        self._link_text: list[str] = []
        self.h1: list[str] = []
        self._in_h1 = False
        self._h1_parts: list[str] = []
        self._skip_depth = 0
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ad = {str(k).lower(): (v or "") for k, v in attrs}
        if t == "title":
            self.in_title = True
        elif t == "meta":
            key = (ad.get("property") or ad.get("name") or "").strip().lower()
            content = ad.get("content")
            if key and content is not None and key not in self.meta:
                self.meta[key] = content.strip()
        elif t == "link":
            rel = (ad.get("rel") or "").lower().split()
            if "canonical" in rel and ad.get("href"):
                self.canonical = ad.get("href")
        elif t == "a":
            href = ad.get("href")
            if href:
                self._current_href = href.strip()
                self._link_text = []
        elif t in ("script", "style", "noscript", "template"):
            self._skip_depth += 1
        elif t == "h1":
            self._in_h1 = True
            self._h1_parts = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "a" and self._current_href is not None:
            self.links.append((self._current_href, " ".join("".join(self._link_text).split())[:200]))
            self._current_href = None
            self._link_text = []
        elif t in ("script", "style", "noscript", "template") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "h1" and self._in_h1:
            self._in_h1 = False
            text = " ".join("".join(self._h1_parts).split())
            if text:
                self.h1.append(text[:300])

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self._current_href is not None:
            self._link_text.append(data)
        if self._in_h1:
            self._h1_parts.append(data)
        if self._skip_depth == 0:
            s = data.strip()
            if s:
                self.text_parts.append(s)


def extract_metadata(html: str, base_url: str = "", max_links: int = 25) -> dict:
    """HTML 문자열에서 title·description·og·canonical·links·text_preview 추출."""
    max_links = _clamp_int(max_links, 0, MAX_LINKS, 25)
    parser = _MetadataParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:  # noqa: BLE001 — 깨진 HTML 이어도 최대한 수집
        pass
    title = " ".join("".join(parser.title_parts).split())[:300]
    meta = parser.meta
    description = (meta.get("description") or meta.get("og:description")
                   or meta.get("twitter:description") or "")[:1000]
    og = {k: v[:1000] for k, v in meta.items()
          if k.startswith("og:") or k.startswith("twitter:")}
    links: list[dict] = []
    seen: set[str] = set()
    for href, text in parser.links:
        if not href or href.startswith(("javascript:", "data:", "mailto:", "tel:")):
            continue
        resolved = urllib.parse.urljoin(base_url or "", href)
        if not resolved.lower().startswith(("http://", "https://")):
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        links.append({"href": resolved, "text": text})
        if len(links) >= max_links:
            break
    canonical = None
    if parser.canonical:
        canonical = urllib.parse.urljoin(base_url or "", parser.canonical)
    text_preview = " ".join(parser.text_parts)
    text_preview = re.sub(r"\s+", " ", text_preview).strip()[:1200]
    return {
        "title": title,
        "description": description,
        "og": og,
        "canonical": canonical,
        "h1": parser.h1[:10],
        "links": links,
        "links_truncated": len(seen) >= max_links,
        "text_preview": text_preview,
    }


def _json_path_get(obj: Any, path: str) -> tuple[bool, Any]:
    """'a.b.0.c' 점 경로 조회 → (exists, value)."""
    if obj is None or not path:
        return False, None
    cur = obj
    for part in str(path).split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
            else:
                return False, None
        elif isinstance(cur, list):
            try:
                idx = int(part)
            except ValueError:
                return False, None
            if -len(cur) <= idx < len(cur):
                cur = cur[idx]
            else:
                return False, None
        else:
            return False, None
    return True, cur


def _trim_value(v: Any, limit: int = 500) -> Any:
    """결과에 넣기 전 큰 값 자르기(경로 검사 결과용)."""
    if isinstance(v, str):
        return v if len(v) <= limit else v[:limit] + "...[truncated]"
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    if isinstance(v, list):
        return [_trim_value(x, 100) for x in v[:10]]
    if isinstance(v, dict):
        return {str(k): _trim_value(x, 100) for k, x in list(v.items())[:10]}
    return str(v)[:limit]


# ---------------------------------------------------------------------------
# 결과 2MB 캡
# ---------------------------------------------------------------------------
def _json_default(o: Any) -> Any:
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    if isinstance(o, (set, tuple)):
        return list(o)
    return str(o)


def compact_json(obj: Any) -> str:
    """서버(fleetlib)와 동일한 규칙의 compact JSON 직렬화."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=_json_default)


def _deep_plain(obj: Any) -> Any:
    """JSON 직렬화 가능한 순수 dict/list/str/num/bool/None 으로 변환."""
    return json.loads(compact_json(obj))


def _find_largest(obj: Any) -> Optional[tuple[Any, Any, int, str]]:
    """가장 큰 문자열/리스트 (container, key, length, kind) 반환."""
    best: Optional[tuple[Any, Any, int, str]] = None
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            items = cur.items()
        elif isinstance(cur, list):
            items = enumerate(cur)
        else:
            continue
        for k, v in list(items):
            if isinstance(v, str):
                n = len(v)
                if best is None or n > best[2]:
                    best = (cur, k, n, "str")
            elif isinstance(v, list):
                n = len(v)
                if best is None or n > best[2]:
                    best = (cur, k, n, "list")
                stack.append(v)
            elif isinstance(v, dict):
                stack.append(v)
    return best


def fit_result(result: Any, max_bytes: int = MAX_RESULT_BYTES - RESULT_SAFETY_MARGIN) -> Any:
    """결과를 서버 2MB 캡 이하로 맞춘다. 초과 시 큰 문자열·리스트를 잘라내고
    `_truncated: true`, `_original_bytes` 를 표시한다."""
    if not isinstance(result, dict):
        result = {"ok": True, "value": result}
    max_bytes = max(1024, int(max_bytes))
    try:
        raw = compact_json(result).encode("utf-8")
    except Exception:  # noqa: BLE001
        fallback = {"ok": False, "error": "unserializable_result", "repr": repr(result)[:1000]}
        return fallback
    if len(raw) <= max_bytes:
        return result
    original_bytes = len(raw)
    budget = max_bytes - 512  # _truncated/_original_bytes 키 여유
    try:
        trimmed = _deep_plain(result)
    except Exception:  # noqa: BLE001
        trimmed = {"ok": False, "error": "unserializable_result", "repr": repr(result)[:1000]}
    for _ in range(200):
        size = len(compact_json(trimmed).encode("utf-8"))
        if size <= budget:
            break
        tgt = _find_largest(trimmed)
        if tgt is None:
            break
        container, key, length, kind = tgt
        overflow = size - budget
        if kind == "str":
            cur = container[key]  # type: ignore[index]
            keep = length - overflow - 32
            if keep < 64:
                keep = max(0, length // 2)
            container[key] = cur[:keep] + ("...[truncated]" if keep < length else "")  # type: ignore[index]
        else:
            cur_list = container[key]  # type: ignore[index]
            n = len(cur_list)
            keep = max(0, int(n * budget / max(1, size)) - 1)
            if keep >= n:
                keep = n - 1
            container[key] = cur_list[:keep]  # type: ignore[index]
        if len(compact_json(trimmed).encode("utf-8")) >= size:
            break
    if isinstance(trimmed, dict):
        trimmed["_truncated"] = True
        trimmed["_original_bytes"] = original_bytes
        if len(compact_json(trimmed).encode("utf-8")) <= max_bytes:
            return trimmed
    # 최후 수납: 미리보기 문자열 하나로 축소
    text = raw.decode("utf-8", "replace")
    preview = text[: max(0, max_bytes - 300)]
    fb: dict[str, Any] = {"_truncated": True, "_original_bytes": original_bytes,
                          "ok": False, "preview": preview}
    while len(compact_json(fb).encode("utf-8")) > max_bytes and fb["preview"]:
        fb["preview"] = fb["preview"][: len(fb["preview"]) // 2]
    return fb


# ---------------------------------------------------------------------------
# Fleet HTTP 클라이언트 (아웃바운드 전용)
# ---------------------------------------------------------------------------
class FleetClient:
    """`/fleet/v1/*` HTTPS Pull 클라이언트. 아웃바운드 연결만 하며 포트를 열지 않는다."""

    def __init__(self, fleet_url: str, token: Optional[str] = None,
                 timeout: float = DEFAULT_HTTP_TIMEOUT, llm_timeout: float = DEFAULT_LLM_TIMEOUT):
        self.fleet_url = normalize_fleet_url(fleet_url)
        self.token = token
        self.timeout = float(timeout)
        self.llm_timeout = float(llm_timeout)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def url_for(self, path: str) -> str:
        if not path.startswith("/"):
            path = "/" + path
        return self.fleet_url + path

    def _request(self, method: str, path: str, body: Optional[dict] = None, *,
                token: Optional[str] = None, auth: bool = True,
                timeout: Optional[float] = None) -> Any:
        data = None if body is None else compact_json(body).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "astra-fleet-worker/%s" % VERSION,
        }
        tok = token if token is not None else self.token
        if auth and tok:
            headers["Authorization"] = "Bearer " + tok
        req = urllib.request.Request(self.url_for(path), data=data, headers=headers, method=method)
        status: Optional[int] = None
        raw = b""
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                status = int(resp.status)
                raw = resp.read()
        except urllib.error.HTTPError as e:
            status = int(e.code)
            try:
                raw = e.read() or b""
            except Exception:  # noqa: BLE001
                raw = b""
        except (urllib.error.URLError, OSError, TimeoutError, http_client.HTTPException) as e:
            raise FleetError("network_error:%s" % type(e).__name__) from e
        try:
            obj = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            obj = {"raw": raw[:500].decode("utf-8", "replace")}
        if status is not None and 200 <= status < 300:
            return obj
        code = obj.get("error") if isinstance(obj, dict) else None
        msg = "http_%s:%s" % (status, code if code else "error")
        if status in (401, 403):
            raise AuthError(msg, status=status, code=code, body=obj)
        if status is not None and status >= 500:
            raise ServerError(msg, status=status, code=code, body=obj)
        raise FleetError(msg, status=status, code=code, body=obj)

    # -- API --
    def enroll(self, body: dict) -> dict:
        return self._request("POST", "/fleet/v1/enroll", body, auth=False)

    def claim(self, free_slots: int, caps: Any) -> dict:
        return self._request("POST", "/fleet/v1/claim",
                             {"free_slots": int(free_slots), "caps": sorted(parse_caps(caps))})

    def heartbeat(self, leases: list[dict]) -> dict:
        return self._request("POST", "/fleet/v1/heartbeat", {"leases": leases})

    def result(self, job_id: str, attempt: int, status: str,
               result: Any = None, error: Optional[str] = None,
               retryable: bool = True) -> dict:
        body: dict[str, Any] = {"job_id": job_id, "attempt": int(attempt), "status": status}
        if result is not None:
            body["result"] = result
        if error is not None:
            body["error"] = str(error)[:2000]
        if not retryable:
            body["retryable"] = False
        return self._request("POST", "/fleet/v1/result", body)

    def llm(self, body: dict) -> dict:
        return self._request("POST", "/fleet/v1/llm", body, timeout=self.llm_timeout)


# ---------------------------------------------------------------------------
# 토큰 파일
# ---------------------------------------------------------------------------
def write_token_file(path: str, token: str, meta: Optional[dict] = None) -> str:
    """토큰을 0600 파일로 원자적 저장. 선택적으로 0600 메타 JSON 동봉."""
    path = os.path.abspath(os.path.expanduser(path))
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(str(token).strip() + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    os.chmod(path, 0o600)
    if meta is not None:
        meta_path = path + ".meta.json"
        fd2 = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd2, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)
        os.chmod(meta_path, 0o600)
    return path


def read_token_file(path: str) -> str:
    p = os.path.abspath(os.path.expanduser(path))
    with open(p, "r", encoding="utf-8") as f:
        token = f.read().strip()
    if not token:
        raise ValueError("empty_token_file:%s" % p)
    return token


def read_meta_file(path: str) -> dict:
    p = os.path.abspath(os.path.expanduser(path)) + ".meta.json"
    try:
        with open(p, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def enroll_worker(fleet_url: str, code: str, slots: int = DEFAULT_SLOTS,
                  caps: Any = DEFAULT_CAPS, timeout: float = DEFAULT_HTTP_TIMEOUT) -> dict:
    """1회용 가입 코드 → 워커 토큰 교환."""
    client = FleetClient(fleet_url, token=None, timeout=timeout)
    body = {"code": str(code).strip(), "slots": int(slots), "caps": sorted(parse_caps(caps))}
    res = client.enroll(body)
    if not isinstance(res, dict) or not res.get("ok") or not isinstance(res.get("token"), str) or not res.get("token"):
        raise FleetError("enroll_response_missing_token", status=200, code="bad_enroll_response")
    return res


# ---------------------------------------------------------------------------
# 작업 핸들러
# ---------------------------------------------------------------------------
@dataclass
class JobContext:
    worker_id: str
    node: str
    cancel_event: threading.Event
    llm_call: Callable[[dict], dict]
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    llm_timeout: float = DEFAULT_LLM_TIMEOUT


def _sleep_cancellable(seconds: float, cancel_event: threading.Event) -> None:
    deadline = time.time() + seconds
    while True:
        if cancel_event.is_set():
            raise JobCancelled("cancelled_during_delay")
        remaining = deadline - time.time()
        if remaining <= 0:
            return
        cancel_event.wait(min(0.05, remaining))


def _maybe_delay(payload: dict, ctx: JobContext) -> None:
    delay = _clamp_float(payload.get("delay_s"), 0.0, MAX_DELAY_S, 0.0)
    if delay > 0:
        _sleep_cancellable(delay, ctx.cancel_event)


def _normalize_task(raw: Any) -> str:
    task = str(raw or "").strip().lower()
    if not task:
        return DEFAULT_TASK
    if task not in ALLOWED_TASKS:
        logger.warning("invalid llm task=%r; falling back to %s", task, DEFAULT_TASK)
        return DEFAULT_TASK
    return task


def call_llm(ctx: JobContext, messages: list[dict], task: str,
             model: str = "hermes-auto", max_tokens: Optional[int] = None) -> dict:
    """`/fleet/v1/llm` 경유 LLM 호출. worker_id + task 를 함께 보내 lane_router 분산을 받는다."""
    task = _normalize_task(task)
    body: dict[str, Any] = {
        "model": model or "hermes-auto",
        "messages": messages,
        "worker_id": ctx.worker_id or ctx.node or "worker",
        "task": task,
        "stream": False,
    }
    if max_tokens:
        body["max_tokens"] = _clamp_int(max_tokens, 1, 8192, 512)
    resp = ctx.llm_call(body)
    if not isinstance(resp, dict):
        raise FleetError("llm_bad_response")
    choices = resp.get("choices") or []
    content = ""
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        content = msg.get("content") if isinstance(msg, dict) else ""
        if not content:
            content = choices[0].get("text") or ""
    if not content and resp.get("error"):
        raise FleetError("llm_error:%s" % resp.get("error"))
    return {"content": content if isinstance(content, str) else str(content),
            "model": resp.get("model"), "usage": resp.get("usage")}


def _handle_noop(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    return {"ok": True, "noop": True, "worker_id": ctx.worker_id, "node": ctx.node,
            "ts": time.time()}


def _handle_echo(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    return {"ok": True, "echo": payload, "worker_id": ctx.worker_id, "node": ctx.node}


def _run_light_checks(payload: dict, status: int, text: str) -> tuple[bool, dict]:
    checks: dict[str, Any] = {}
    ok = True
    if payload.get("expect_status") is not None:
        exp = payload.get("expect_status")
        items = exp if isinstance(exp, list) else [exp]
        allowed: list[int] = []
        for x in items:
            try:
                allowed.append(int(x))
            except (TypeError, ValueError):
                continue
        passed = status in allowed
        checks["expect_status"] = {"passed": passed, "expected": allowed, "actual": status}
        ok = ok and passed
    if payload.get("contains") is not None:
        raw = payload.get("contains")
        items = raw if isinstance(raw, list) else [raw]
        res = {}
        for s in items:
            s = str(s)
            res[s] = s in text
        passed = all(res.values()) if res else True
        checks["contains"] = {"passed": passed, "results": res}
        ok = ok and passed
    if payload.get("json_equals") is not None or payload.get("json_path") is not None:
        parsed = None
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
        if payload.get("json_equals") is not None and isinstance(payload.get("json_equals"), dict):
            eq_res: dict[str, Any] = {}
            for path, expected in payload["json_equals"].items():
                exists, val = _json_path_get(parsed, str(path)) if parsed is not None else (False, None)
                eq_res[str(path)] = {"passed": bool(exists and val == expected),
                                     "expected": _trim_value(expected),
                                     "actual": _trim_value(val) if exists else None}
            passed = all(v["passed"] for v in eq_res.values())
            checks["json_equals"] = {"passed": passed, "results": eq_res}
            ok = ok and passed
        if payload.get("json_path"):
            path = str(payload["json_path"])
            exists, val = _json_path_get(parsed, path) if parsed is not None else (False, None)
            passed = bool(exists and val not in (None, False, "", [], {}))
            checks["json_path"] = {"passed": passed, "path": path,
                                   "exists": exists, "value": _trim_value(val)}
            ok = ok and passed
    return ok, checks


def _handle_light(payload: dict, ctx: JobContext) -> dict:
    """HTTP GET/JSON 체크 + 텍스트 요약(/fleet/v1/llm)."""
    _maybe_delay(payload, ctx)
    task = _normalize_task(payload.get("task"))
    out: dict[str, Any] = {"ok": True, "worker_id": ctx.worker_id, "node": ctx.node, "task": task}
    url = payload.get("url")
    if url:
        timeout = _clamp_float(payload.get("timeout_s"), 1.0, 30.0, ctx.http_timeout)
        max_bytes = _clamp_int(payload.get("max_bytes"), 1024, 2 * 1024 * 1024, 512 * 1024)
        res = fetch_url(url, timeout=timeout, max_bytes=max_bytes, cancel_event=ctx.cancel_event)
        text, charset = _decode_body(res["body"], res["content_type"])
        checks_ok, checks = _run_light_checks(payload, res["status"], text)
        out.update({
            "url": url,
            "final_url": res["final_url"],
            "status": res["status"],
            "content_type": res["content_type"],
            "bytes_read": len(res["body"]),
            "truncated": res["truncated"],
            "checks": checks,
        })
        if checks:
            out["ok"] = checks_ok
        else:
            out["ok"] = 200 <= res["status"] < 300
        if payload.get("summarize") or payload.get("prompt"):
            prompt = str(payload.get("prompt") or "Summarize the following content concisely.")
            max_in = _clamp_int(payload.get("max_input_chars"), 1000, 50000, 12000)
            messages = [
                {"role": "system", "content": "You are a concise, accurate worker assistant."},
                {"role": "user", "content": prompt + "\n\n" + text[:max_in]},
            ]
            llm = call_llm(ctx, messages, task, max_tokens=payload.get("max_tokens"))
            out["summary"] = llm["content"]
            if llm.get("model"):
                out["model"] = llm["model"]
        return out

    if payload.get("text") is not None or payload.get("prompt") is not None:
        prompt = str(payload.get("prompt") or "Summarize the following text concisely.")
        text = str(payload.get("text") or "")
        max_in = _clamp_int(payload.get("max_input_chars"), 1000, 50000, 12000)
        messages = [
            {"role": "system", "content": "You are a concise, accurate worker assistant."},
            {"role": "user", "content": prompt + ("\n\n" + text[:max_in] if text else "")},
        ]
        llm = call_llm(ctx, messages, task, max_tokens=payload.get("max_tokens"))
        out.update({
            "summary": llm["content"],
            "input_chars": min(len(text), max_in),
            "task": task,
        })
        if llm.get("model"):
            out["model"] = llm["model"]
        if payload.get("contains") is not None:
            checks_ok, checks = _run_light_checks(payload, 200, text)
            out["checks"] = checks
            out["ok"] = checks_ok
        return out

    raise NonRetryableError("light_payload_requires_url_or_text")


def _handle_crawl(payload: dict, ctx: JobContext) -> dict:
    """공개 URL fetch + HTML 메타데이터 추출."""
    _maybe_delay(payload, ctx)
    url = payload.get("url")
    if not url:
        raise NonRetryableError("crawl_url_required")
    timeout = _clamp_float(payload.get("timeout_s"), 1.0, 30.0, ctx.http_timeout)
    max_bytes = _clamp_int(payload.get("max_bytes"), 1024, MAX_FETCH_BYTES, 1024 * 1024)
    max_links = _clamp_int(payload.get("max_links"), 0, MAX_LINKS, 25)
    res = fetch_url(url, timeout=timeout, max_bytes=max_bytes, cancel_event=ctx.cancel_event)
    text, charset = _decode_body(res["body"], res["content_type"])
    ctype = (res["content_type"] or "").lower()
    looks_html = "html" in ctype or text.lstrip()[:200].lower().startswith(("<!doctype html", "<html"))
    out: dict[str, Any] = {
        "ok": 200 <= res["status"] < 300,
        "url": url,
        "final_url": res["final_url"],
        "status": res["status"],
        "content_type": res["content_type"],
        "charset": charset,
        "bytes_read": len(res["body"]),
        "truncated": res["truncated"],
        "redirects": len(res["redirects"]),
    }
    if looks_html:
        out.update(extract_metadata(text, res["final_url"], max_links=max_links))
    else:
        out.update({
            "title": "",
            "description": "",
            "og": {},
            "canonical": None,
            "h1": [],
            "links": [],
            "links_truncated": False,
            "text_preview": re.sub(r"\s+", " ", text).strip()[:1200],
        })
    return out


def execute_job(kind: str, payload: Any, ctx: JobContext) -> dict:
    """지원 kind 디스패치. 미지원 kind 는 NonRetryableError."""
    if not isinstance(payload, dict):
        payload = {} if payload is None else {"value": payload}
    k = (kind or "").strip().lower()
    if k == "noop":
        return _handle_noop(payload, ctx)
    if k == "echo":
        return _handle_echo(payload, ctx)
    if k == "light":
        return _handle_light(payload, ctx)
    if k == "crawl":
        return _handle_crawl(payload, ctx)
    raise NonRetryableError("unsupported_kind:%s" % (k or "empty"))


# ---------------------------------------------------------------------------
# 워커 에이전트
# ---------------------------------------------------------------------------
@dataclass
class _JobState:
    job_id: str
    kind: str
    attempt: int
    cancel_event: threading.Event = field(default_factory=threading.Event)
    cancel_source: str = ""
    cancel_reason: str = ""
    thread: Optional[threading.Thread] = None


class WorkerAgent:
    """claim → 작업 실행 + heartbeat(30초) → result 루프."""

    def __init__(self, fleet_url: str = DEFAULT_FLEET_URL, token: Optional[str] = None,
                 token_file: Optional[str] = None, worker_id: Optional[str] = None,
                 node: Optional[str] = None, slots: int = DEFAULT_SLOTS,
                 caps: Any = DEFAULT_CAPS, heartbeat_interval: float = DEFAULT_HEARTBEAT_S,
                 poll_interval: float = DEFAULT_POLL_S, http_timeout: float = DEFAULT_HTTP_TIMEOUT,
                 llm_timeout: float = DEFAULT_LLM_TIMEOUT, backoff_base: float = DEFAULT_BACKOFF_BASE,
                 max_backoff: float = DEFAULT_MAX_BACKOFF,
                 max_result_bytes: int = MAX_RESULT_BYTES - RESULT_SAFETY_MARGIN,
                 shutdown_grace: float = DEFAULT_SHUTDOWN_GRACE,
                 client: Optional[FleetClient] = None):
        self.fleet_url = normalize_fleet_url(fleet_url)
        self.token = token
        self.token_file = token_file
        self.worker_id = worker_id or ""
        self.node = node or ""
        self.slots = _clamp_int(slots or DEFAULT_SLOTS, 1, 64, DEFAULT_SLOTS)
        self.caps = parse_caps(caps) or parse_caps(DEFAULT_CAPS)
        self.heartbeat_interval = max(0.05, float(heartbeat_interval))
        self.poll_interval = max(0.01, float(poll_interval))
        self.http_timeout = max(1.0, float(http_timeout))
        self.llm_timeout = max(1.0, float(llm_timeout))
        self.backoff_base = max(0.01, float(backoff_base))
        self.max_backoff = max(self.backoff_base, float(max_backoff))
        self.max_result_bytes = max(1024, int(max_result_bytes))
        self.shutdown_grace = max(0.1, float(shutdown_grace))
        self._client = client or FleetClient(self.fleet_url, token=token,
                                             timeout=self.http_timeout, llm_timeout=self.llm_timeout)
        if self._client.token is None and token is not None:
            self._client.token = token
        self._stop = threading.Event()
        self._stop_reason = ""
        self._lock = threading.RLock()
        self._inflight: dict[str, _JobState] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._hb_thread: Optional[threading.Thread] = None
        self._error_streak = 0
        self.stats = {"claimed": 0, "done": 0, "failed": 0, "cancelled": 0,
                      "errors": 0, "heartbeats": 0, "cancels": 0}

    # -- 생명주기 --
    def request_stop(self, reason: str = "stop") -> None:
        self._stop_reason = reason
        self._stop.set()

    def backoff_delay(self, streak: int) -> float:
        """지수 백오프: base·2^(streak-1), 최대 max_backoff."""
        streak = max(1, int(streak))
        return min(self.max_backoff, self.backoff_base * (2 ** (streak - 1)))

    def run(self) -> None:
        logger.info("worker starting worker_id=%s node=%s fleet_url=%s slots=%d caps=%s hb=%.2fs poll=%.2fs",
                    self.worker_id or "-", self.node or "-", self.fleet_url, self.slots,
                    ",".join(sorted(self.caps)), self.heartbeat_interval, self.poll_interval)
        self._hb_thread = threading.Thread(target=self._heartbeat_loop,
                                           name="fleet-heartbeat", daemon=True)
        self._hb_thread.start()
        try:
            while not self._stop.is_set():
                self._reap()
                with self._lock:
                    active = len(self._inflight)
                free = self.slots - active
                if free > 0 and not self._stop.is_set():
                    try:
                        self._claim_and_dispatch(free)
                        self._error_streak = 0
                    except Exception as e:  # noqa: BLE001 — 어떤 일시 오류에도 생존
                        self._error_streak += 1
                        self.stats["errors"] += 1
                        delay = self.backoff_delay(self._error_streak)
                        logger.warning("fleet claim error (%s: %s); reconnect backoff %.3fs",
                                       type(e).__name__, e, delay)
                        self._stop.wait(delay)
                        continue
                wait = self.poll_interval if active == 0 else min(self.poll_interval, 0.1)
                self._stop.wait(wait)
        finally:
            self._shutdown()
        logger.info("worker exited cleanly")

    # -- claim / dispatch --
    def _reap(self) -> None:
        with self._lock:
            dead = [jid for jid, t in self._threads.items() if not t.is_alive()]
            for jid in dead:
                self._threads.pop(jid, None)

    def _claim_and_dispatch(self, free: int) -> None:
        resp = self._client.claim(free_slots=free, caps=sorted(self.caps))
        if not isinstance(resp, dict):
            return
        wid = resp.get("worker_id")
        if wid and not self.worker_id:
            self.worker_id = str(wid)
        node = resp.get("node")
        if node and not self.node:
            self.node = str(node)
        jobs = resp.get("jobs") or []
        if jobs:
            logger.info("claimed jobs=%d free_slots=%d", len(jobs), free)
        for job in jobs:
            if isinstance(job, dict):
                self._dispatch(job)

    def _dispatch(self, job: dict) -> None:
        job_id = str(job.get("id") or job.get("job_id") or "")
        if not job_id:
            return
        kind = str(job.get("kind") or "")
        payload = job.get("payload")
        if not isinstance(payload, dict):
            payload = {} if payload is None else {"value": payload}
        try:
            attempt = int(job.get("attempt") or 0)
        except (TypeError, ValueError):
            attempt = 0
        state = _JobState(job_id=job_id, kind=kind, attempt=attempt)
        th = threading.Thread(target=self._run_job, args=(state, payload),
                              name="fleet-job-%s" % job_id, daemon=True)
        state.thread = th
        with self._lock:
            self._inflight[job_id] = state
            self._threads[job_id] = th
            self.stats["claimed"] += 1
        th.start()

    # -- job execution --
    def _run_job(self, state: _JobState, payload: dict) -> None:
        logger.info("job start job_id=%s kind=%s attempt=%d", state.job_id, state.kind, state.attempt)
        ctx = JobContext(worker_id=self.worker_id or self.node or "worker", node=self.node,
                         cancel_event=state.cancel_event, llm_call=self._llm_call,
                         http_timeout=self.http_timeout, llm_timeout=self.llm_timeout)
        try:
            result = execute_job(state.kind, payload, ctx)
            if state.cancel_event.is_set():
                raise JobCancelled(state.cancel_reason or "cancelled")
            self._submit_result(state, "done", result=result)
        except JobCancelled as e:
            self.stats["cancelled"] += 1
            reason = state.cancel_reason or str(e) or "cancelled"
            if state.cancel_source == "shutdown":
                logger.info("job aborted by shutdown job_id=%s kind=%s attempt=%d",
                            state.job_id, state.kind, state.attempt)
                self._submit_result(state, "failed", error="worker_shutdown", retryable=True,
                                    attempts=1, timeout=3.0)
            else:
                logger.info("job cancelled job_id=%s kind=%s attempt=%d reason=%s",
                            state.job_id, state.kind, state.attempt, reason)
        except SSRFBlocked as e:
            self.stats["failed"] += 1
            logger.warning("job blocked job_id=%s kind=%s reason=ssrf_blocked:%s",
                           state.job_id, state.kind, e)
            self._submit_result(state, "failed", error="ssrf_blocked:%s" % e, retryable=False)
        except NonRetryableError as e:
            self.stats["failed"] += 1
            logger.warning("job failed job_id=%s kind=%s error=%s retryable=false",
                           state.job_id, state.kind, e)
            self._submit_result(state, "failed", error=str(e), retryable=False)
        except Exception as e:  # noqa: BLE001
            if state.cancel_event.is_set():
                self.stats["cancelled"] += 1
                logger.info("job cancelled during handling job_id=%s reason=%s",
                            state.job_id, state.cancel_reason or "cancelled")
            else:
                self.stats["failed"] += 1
                logger.warning("job failed job_id=%s kind=%s error=%s: %s",
                               state.job_id, state.kind, type(e).__name__, e)
                self._submit_result(state, "failed",
                                    error="%s: %s" % (type(e).__name__, str(e)[:1500]),
                                    retryable=True)
        finally:
            with self._lock:
                self._inflight.pop(state.job_id, None)
                self._threads.pop(state.job_id, None)

    def _llm_call(self, body: dict) -> dict:
        """`/fleet/v1/llm` 요청. worker_id + task 를 보장한다(lane_router 분산용)."""
        b = dict(body)
        if not b.get("worker_id"):
            b["worker_id"] = self.worker_id or self.node or "worker"
        task = str(b.get("task") or "").strip().lower()
        if task not in ALLOWED_TASKS:
            if task:
                logger.warning("invalid llm task=%r; falling back to %s", task, DEFAULT_TASK)
            task = DEFAULT_TASK
        b["task"] = task
        b.setdefault("model", "hermes-auto")
        b.pop("api_key", None)
        b.pop("api_base", None)
        return self._client.llm(b)

    def _submit_result(self, state: _JobState, status: str, result: Any = None,
                       error: Optional[str] = None, retryable: bool = True,
                       attempts: int = 3, timeout: Optional[float] = None) -> bool:
        payload_result: Any = None
        if result is not None:
            if not isinstance(result, dict):
                result = {"ok": True, "value": result}
            payload_result = fit_result(result, self.max_result_bytes)
        last_err: Optional[BaseException] = None
        tries_left = max(1, int(attempts))
        while tries_left > 0:
            tries_left -= 1
            try:
                if status == "done":
                    resp = self._send_result(state, "done", payload_result, None, True)
                else:
                    resp = self._send_result(state, "failed", None, error, retryable)
                final = (resp or {}).get("status") if isinstance(resp, dict) else None
                if status == "done":
                    self.stats["done"] += 1
                    bytes_len = len(compact_json(payload_result).encode("utf-8")) if payload_result is not None else 0
                    logger.info("job done job_id=%s kind=%s attempt=%d bytes=%d status=%s",
                                state.job_id, state.kind, state.attempt, bytes_len, final or "done")
                else:
                    logger.info("job result submitted job_id=%s kind=%s attempt=%d status=failed outcome=%s",
                                state.job_id, state.kind, state.attempt, final or "failed")
                return True
            except FleetError as e:
                last_err = e
                if e.status == 409:
                    logger.warning("result stale job_id=%s attempt=%d error=%s (attempt fencing)",
                                   state.job_id, state.attempt, e.code or e)
                    return False
                if e.status == 413 and status == "done" and payload_result is not None:
                    cur = len(compact_json(payload_result).encode("utf-8"))
                    new_limit = max(512, min(self.max_result_bytes, cur // 2))
                    logger.warning("result too large job_id=%s (413, bytes=%d); shrinking to <=%d",
                                   state.job_id, cur, new_limit)
                    payload_result = fit_result(payload_result, new_limit)
                    if tries_left <= 0:
                        tries_left = 1  # 413 축소 재시도 한 번 더
                    continue
                if e.status is not None and 400 <= e.status < 500 and e.status != 429:
                    logger.warning("result rejected job_id=%s error=%s", state.job_id, e)
                    return False
                if tries_left > 0:
                    logger.warning("result submit transient error job_id=%s (%s); retrying", state.job_id, e)
                    time.sleep(0.2)
                    continue
                logger.warning("result submit failed job_id=%s error=%s", state.job_id, e)
                return False
            except Exception as e:  # noqa: BLE001
                last_err = e
                logger.warning("result submit exception job_id=%s: %s: %s",
                               state.job_id, type(e).__name__, e)
                return False
        if last_err is not None:
            logger.warning("result submit gave up job_id=%s error=%s", state.job_id, last_err)
        return False

    def _send_result(self, state: _JobState, status: str, result: Any,
                     error: Optional[str], retryable: bool) -> dict:
        return self._client.result(state.job_id, state.attempt, status,
                                   result=result, error=error, retryable=retryable)

    # -- heartbeat --
    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self.heartbeat_interval):
            try:
                self.heartbeat_once()
            except Exception as e:  # noqa: BLE001
                logger.warning("heartbeat error (%s: %s)", type(e).__name__, e)

    def heartbeat_once(self) -> Optional[dict]:
        with self._lock:
            leases = [{"job_id": jid, "attempt": st.attempt}
                      for jid, st in self._inflight.items()]
        if not leases:
            return None
        resp = self._client.heartbeat(leases)
        self.stats["heartbeats"] += 1
        if isinstance(resp, dict):
            for c in (resp.get("cancel") or []):
                if not isinstance(c, dict):
                    continue
                jid = str(c.get("job_id") or "")
                with self._lock:
                    st = self._inflight.get(jid)
                if st is not None and not st.cancel_event.is_set():
                    st.cancel_source = "server"
                    st.cancel_reason = str(c.get("reason") or "cancelled")
                    st.cancel_event.set()
                    self.stats["cancels"] += 1
                    logger.info("heartbeat cancel job_id=%s attempt=%d reason=%s",
                                jid, st.attempt, st.cancel_reason)
        return resp

    # -- graceful shutdown --
    def _shutdown(self) -> None:
        reason = self._stop_reason or "stop"
        self._stop.set()
        with self._lock:
            states = list(self._inflight.values())
            threads = list(self._threads.values())
        if states:
            logger.info("worker shutting down (%s); inflight=%d", reason, len(states))
        else:
            logger.info("worker shutting down (%s); inflight=0", reason)
        for st in states:
            st.cancel_source = "shutdown"
            st.cancel_reason = "shutdown"
            st.cancel_event.set()
        deadline = time.time() + self.shutdown_grace
        for t in threads:
            if t is None or t is threading.current_thread():
                continue
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            t.join(timeout=remaining)
        alive = sum(1 for t in threads if t is not None and t.is_alive())
        logger.info("graceful shutdown complete (%s); alive_threads=%d", reason, alive)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    env = os.environ
    ap = argparse.ArgumentParser(
        prog="worker_agent.py",
        description="astra-fleet worker agent (HTTPS pull-only, no inbound ports)",
    )
    ap.add_argument("--fleet-url", default=env.get("FLEET_URL", DEFAULT_FLEET_URL),
                    help="fleet base URL (default: %s)" % DEFAULT_FLEET_URL)
    ap.add_argument("--enroll-code", default=None,
                    help="1회용 가입 코드 — 워커 토큰으로 교환해 --token-file 에 0600 저장 "
                         "(환경변수로 상시 상속되지 않도록 CLI 플래그로만 받는다)")
    ap.add_argument("--enroll-only", action="store_true",
                    help="--enroll-code 로 가입만 하고 종료")
    ap.add_argument("--token-file", default=env.get("FLEET_TOKEN_FILE", DEFAULT_TOKEN_FILE),
                    help="워커 토큰 파일 경로 (default: %s)" % DEFAULT_TOKEN_FILE)
    ap.add_argument("--node-name", default=env.get("NODE_NAME"),
                    help="노드 이름(라벨, 로그·enroll 표기용)")
    ap.add_argument("--worker-id", default=env.get("FLEET_WORKER_ID"),
                    help="워커 id (보통 enroll 응답/메타에서 자동)")
    ap.add_argument("--slots", type=int, default=_clamp_int(env.get("SLOTS"), 1, 64, DEFAULT_SLOTS),
                    help="동시 작업 슬롯 수 (default: %d)" % DEFAULT_SLOTS)
    ap.add_argument("--caps", default=env.get("CAPS", DEFAULT_CAPS),
                    help="지원 kind 목록 콤마 구분 (default: %s)" % DEFAULT_CAPS)
    ap.add_argument("--heartbeat-interval", type=float,
                    default=_clamp_float(env.get("HEARTBEAT_INTERVAL"), 0.05, 300.0, DEFAULT_HEARTBEAT_S),
                    help="heartbeat 주기 초 (default: %.0f)" % DEFAULT_HEARTBEAT_S)
    ap.add_argument("--poll-interval", type=float,
                    default=_clamp_float(env.get("POLL_INTERVAL"), 0.01, 60.0, DEFAULT_POLL_S),
                    help="claim 폴링 주기 초 (default: %.0f)" % DEFAULT_POLL_S)
    ap.add_argument("--http-timeout", type=float, default=DEFAULT_HTTP_TIMEOUT)
    ap.add_argument("--llm-timeout", type=float, default=DEFAULT_LLM_TIMEOUT)
    ap.add_argument("--backoff-base", type=float, default=DEFAULT_BACKOFF_BASE,
                    help="재연결 지수 백오프 시작값 초 (default: %.0f)" % DEFAULT_BACKOFF_BASE)
    ap.add_argument("--max-backoff", type=float, default=DEFAULT_MAX_BACKOFF,
                    help="재연결 백오프 상한 초 (default: %.0f)" % DEFAULT_MAX_BACKOFF)
    ap.add_argument("--shutdown-grace", type=float, default=DEFAULT_SHUTDOWN_GRACE,
                    help="SIGTERM 후 진행 작업 대기 상한 초 (default: %.0f)" % DEFAULT_SHUTDOWN_GRACE)
    ap.add_argument("--log-level", default=env.get("LOG_LEVEL", "INFO"))
    ap.add_argument("--version", action="version", version="astra-fleet-worker " + VERSION)
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    level = getattr(logging, str(args.log_level).upper(), logging.INFO)
    logging.basicConfig(level=level, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    fleet_url = normalize_fleet_url(args.fleet_url)
    token_file = os.path.abspath(os.path.expanduser(args.token_file))
    caps = sorted(parse_caps(args.caps)) or sorted(parse_caps(DEFAULT_CAPS))
    slots = _clamp_int(args.slots, 1, 64, DEFAULT_SLOTS)
    worker_id = args.worker_id or ""
    node = args.node_name or ""

    if args.enroll_code:
        try:
            res = enroll_worker(fleet_url, args.enroll_code, slots=slots, caps=caps,
                                timeout=args.http_timeout)
        except FleetError as e:
            logger.error("enroll failed: %s", e)
            return 3
        token = res["token"]
        wid = str(res.get("worker_id") or worker_id)
        node_name = str(res.get("node") or node)
        meta = {
            "worker_id": wid,
            "node": node_name,
            "caps": res.get("caps"),
            "slots": res.get("slots", slots),
            "fleet_url": fleet_url,
            "enrolled_at": time.time(),
            "version": VERSION,
        }
        write_token_file(token_file, token, meta=meta)
        worker_id = worker_id or wid
        node = node or node_name
        logger.info("enrolled worker_id=%s node=%s slots=%s caps=%s token_file=%s",
                    wid, node_name, res.get("slots"), ",".join(res.get("caps") or caps),
                    token_file)
        # 토큰 원문은 출력하지 않는다.
        print(json.dumps({
            "ok": True,
            "worker_id": wid,
            "node": node_name,
            "caps": res.get("caps"),
            "slots": res.get("slots"),
            "token_file": token_file,
        }, ensure_ascii=False))
        if args.enroll_only:
            return 0

    token = os.environ.get("FLEET_WORKER_TOKEN") or ""
    if not token:
        try:
            token = read_token_file(token_file)
        except FileNotFoundError:
            logger.error("worker token not found: %s — run with --enroll-code <CODE> first "
                         "(env FLEET_WORKER_TOKEN also accepted)", token_file)
            return 2
        except (OSError, ValueError) as e:
            logger.error("cannot read token file %s: %s", token_file, e)
            return 2
    if not worker_id or not node:
        meta = read_meta_file(token_file)
        worker_id = worker_id or str(meta.get("worker_id") or "")
        node = node or str(meta.get("node") or args.node_name or "")
    agent = WorkerAgent(
        fleet_url=fleet_url, token=token, token_file=token_file, worker_id=worker_id,
        node=node, slots=slots, caps=caps, heartbeat_interval=args.heartbeat_interval,
        poll_interval=args.poll_interval, http_timeout=args.http_timeout,
        llm_timeout=args.llm_timeout, backoff_base=args.backoff_base,
        max_backoff=args.max_backoff, shutdown_grace=args.shutdown_grace,
    )

    def _on_signal(signum: int, _frame: Any) -> None:
        agent._stop_reason = "SIGTERM" if signum == signal.SIGTERM else "SIGINT"
        agent._stop.set()

    try:
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    except ValueError:  # not main thread (tests importing main directly)
        pass
    agent.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
