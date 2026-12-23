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

- `extract` / `html_extract`: HTML·XML·JSON·텍스트 구조화 추출(제목·헤딩·meta·링크·
  선택자·regex·JSON 경로·정제 텍스트). URL 은 SSRF 검사 후 fetch.
- `transform` / `batch_compute`: 선언적 JSON/CSV/텍스트 파이프라인(filter/map/sort/group/
  aggregate/dedup/normalize/regex_extract/word_count/hash/url_normalize/score/cast/template/limit).
- `verify` / `multi_probe`: 배치 HTTP 상태·헤더·지연·TLS 만료·리다이렉트·내용 검증(SSRF).
- `rss_sitemap`: RSS/Atom/sitemap.xml 파싱·정규화. `safe_eval_expr`: 허용목록 AST 만
  평가하는 안전 표현식(import·exec·getattr·dunder 금지). `sysinfo`: 노드 리소스 감사.
- 새 kind 는 caps 에 `extract,transform,verify,rss_sitemap,safe_eval_expr,sysinfo` 토큰을
  광고한 워커만 `needs=` 게이트로 받는다(구 워커와 100% 호환).

안전 제한(SSRF 방어)
- `crawl`/`light` 가 요청하는 외부 URL 은 http/https 만 허용하고, 호스트를 실제로
  해석(resolve)한 뒤 사설/루프백/링크로컬/멀티캐스트/미지정 IP
  (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1` 등)를
  차단한다. 리다이렉트도 매 홉마다 같은 검사를 다시 한다. 검증한 IP로 직접 연결한다.
"""
from __future__ import annotations

import argparse
import ast
import csv
import datetime
import email.utils as email_utils
import hashlib
import io
import ipaddress
import math
import platform
import shutil
import unicodedata
import xml.etree.ElementTree as ET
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

VERSION = "1.1.0"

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
              resolver: Optional[Callable[..., list]] = None,
              capture_tls: bool = False) -> dict:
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
        tls_info = None
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.settimeout(timeout)
                if capture_tls:
                    try:
                        cert = sock.getpeercert() or {}
                        na = cert.get("notAfter")
                        if na:
                            exp = ssl.cert_time_to_seconds(na)
                            subj = dict(x[0] for x in cert.get("subject", ()) if x)
                            iss = dict(x[0] for x in cert.get("issuer", ()) if x)
                            tls_info = {
                                "not_after": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(exp)),
                                "days_left": int((exp - time.time()) // 86400),
                                "subject": str(subj.get("commonName") or "")[:200],
                                "issuer": str(iss.get("organizationName") or "")[:200],
                            }
                    except Exception:  # noqa: BLE001
                        tls_info = None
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
                "tls": tls_info,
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
    #: 엣지 브리지 등에서 주입하는 SSRF-guarded fetch 대체(없으면 fetch_url 사용)
    fetch: Optional[Callable[..., dict]] = None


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


# ---------------------------------------------------------------------------
# 범용 작업 kind (2026-12-23) — extract / transform / verify / rss_sitemap /
# safe_eval_expr / sysinfo.
#
# 원칙
# - 전부 선언적(payload)으로만 동작한다. 임의 셸 실행·eval/exec·compile·import·
#   getattr·dunder 접근은 없다. 표현식은 AST 허용목록(산술/비교/불리언/첨자/리터럴/
#   소수 허용 함수·허용 문자열·리스트·딕셔너리 메서드)만 평가한다.
# - URL 요청은 모두 validate_public_url + resolve_public_targets(SSRF 검사)를
#   거친 fetch_url(또는 ctx.fetch)로만 나간다. 사설/루프백/링크로컬/CGNAT/메타데이터
#   IP·file:// 등은 SSRFBlocked 로 거부된다.
# - 입력 크기·노드 수·연산 수·결과 크기에 상한을 둔다(2MB 결과 캡과 별개로 입출력
#   상한을 명시해 한 잡이 워커 자원을 고갈시키지 않게 한다).
# ---------------------------------------------------------------------------
GENERAL_KINDS = ("extract", "html_extract", "transform", "batch_compute",
                 "verify", "multi_probe", "rss_sitemap", "safe_eval_expr", "sysinfo")
#: 새 kind 를 실행할 수 있는 워커가 추가로 광고하는 caps 토큰(needs 게이트용).
GENERAL_CAPS = ("extract", "transform", "verify", "rss_sitemap", "safe_eval_expr", "sysinfo")
SUPPORTED_KINDS = ("noop", "echo", "light", "crawl") + GENERAL_KINDS

_MAX_INPUT_CHARS = 2 * 1024 * 1024
_MAX_ROWS = 50000
_MAX_TEXT_FIELD = 500000


def _payload_text(payload: dict, *keys: str, max_chars: int = _MAX_INPUT_CHARS) -> Optional[str]:
    for k in keys:
        v = payload.get(k)
        if isinstance(v, str) and v:
            if len(v) > max_chars:
                raise NonRetryableError("payload_too_large:%s:%d>%d" % (k, len(v), max_chars))
            return v
    return None


def _ctx_fetch(ctx: JobContext, url: str, *, timeout: float = DEFAULT_HTTP_TIMEOUT,
               max_bytes: int = 65536, method: str = "GET", capture_tls: bool = False) -> dict:
    """ctx.fetch(엣지 브리지) 가 있으면 그걸, 없으면 SSRF-guarded fetch_url 을 쓴다."""
    fetch = getattr(ctx, "fetch", None)
    if fetch is not None:
        return fetch(url, timeout=timeout, max_bytes=max_bytes, method=method,
                     cancel_event=ctx.cancel_event, capture_tls=capture_tls)
    return fetch_url(url, method=method, timeout=timeout, max_bytes=max_bytes,
                     cancel_event=ctx.cancel_event, capture_tls=capture_tls)


# ---------------------------------------------------------------------------
# sysinfo — 노드 리소스·버전 감사(읽기 전용)
# ---------------------------------------------------------------------------
def _handle_sysinfo(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    info: dict[str, Any] = {
        "ok": True, "kind": "sysinfo", "worker_id": ctx.worker_id, "node": ctx.node,
        "worker_version": VERSION, "supported_kinds": list(SUPPORTED_KINDS),
    }
    try:
        info["python"] = sys.version.split()[0]
        info["platform"] = "%s %s" % (platform.system(), platform.machine())
        info["cpu_count"] = os.cpu_count()
        try:
            mem: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    parts = v.strip().split()
                    if parts and parts[0].isdigit():
                        mem[k.strip()] = int(parts[0])
            info["mem_total_mb"] = mem.get("MemTotal", 0) // 1024
            info["mem_available_mb"] = (mem.get("MemAvailable", mem.get("MemFree", 0))) // 1024
            info["swap_total_mb"] = mem.get("SwapTotal", 0) // 1024
            info["swap_free_mb"] = mem.get("SwapFree", 0) // 1024
        except OSError:
            pass
        try:
            du = shutil.disk_usage("/")
            info["disk_total_mb"] = int(du.total // (1024 * 1024))
            info["disk_free_mb"] = int(du.free // (1024 * 1024))
            info["disk_used_pct"] = round(100.0 * du.used / du.total, 1) if du.total else None
        except OSError:
            pass
    except Exception as e:  # noqa: BLE001 — 감사 실패가 잡 실패는 아니다
        info["probe_error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
    info["ts"] = time.time()
    return info


# ---------------------------------------------------------------------------
# 안전 표현식 평가기 (AST 허용목록) — safe_eval_expr / transform expr 공용
# ---------------------------------------------------------------------------
_EXPR_MAX_LEN = 1000
_EXPR_MAX_AST_NODES = 250
_EXPR_MAX_DEPTH = 24
_EXPR_MAX_STR = 20000
_EXPR_MAX_INT = 10 ** 15
_EXPR_MAX_SEQ = 5000


def _expr_num(x: Any) -> Optional[float]:
    """CSV 문자열 등 숫자 변환 — 실패하면 None."""
    if isinstance(x, bool):
        return int(x)
    if isinstance(x, (int, float)):
        return x
    if isinstance(x, str):
        s = x.strip().replace(",", "")
        if not s:
            return None
        try:
            if re.fullmatch(r"[+-]?\d+", s):
                return int(s)
            return float(s)
        except ValueError:
            return None
    return None


def _expr_clamp(x: Any, lo: Any, hi: Any) -> Any:
    return max(lo, min(hi, x))


#: 허용 함수(순수 계산·문자열/시퀀스 조회만). getattr/eval/exec/open/__import__ 없음.
_EXPR_ALLOWED_CALLS: dict[str, Any] = {
    "len": len, "abs": abs, "min": min, "max": max, "sum": sum, "round": round,
    "int": int, "float": float, "str": str, "bool": bool, "sorted": sorted,
    "any": any, "all": all, "clamp": _expr_clamp, "num": _expr_num,
}
#: 허용 메서드(str/list/dict 전용, 이름은 밑줄로 시작하지 않는다).
_EXPR_ALLOWED_METHODS = frozenset({
    "lower", "upper", "strip", "lstrip", "rstrip", "title", "capitalize",
    "startswith", "endswith", "replace", "split", "join", "get", "keys",
    "values", "items", "count", "index", "find",
})
_EXPR_NODE_TYPES = (
    ast.Expression, ast.Constant, ast.Name, ast.Load, ast.BinOp, ast.UnaryOp,
    ast.BoolOp, ast.Compare, ast.IfExp, ast.Subscript, ast.Slice, ast.List,
    ast.Tuple, ast.Dict, ast.Set, ast.Call, ast.keyword, ast.Attribute,
    ast.And, ast.Or, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod,
    ast.Pow, ast.UAdd, ast.USub, ast.Not, ast.Eq, ast.NotEq, ast.Lt, ast.LtE,
    ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Is, ast.IsNot,
)


class _ExprError(Exception):
    pass


def _expr_guard_value(v: Any) -> Any:
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            raise _ExprError("non_finite_number")
        if abs(v) > _EXPR_MAX_INT:
            raise _ExprError("number_too_large")
        return v
    if isinstance(v, str):
        if len(v) > _EXPR_MAX_STR:
            raise _ExprError("string_too_large")
        return v
    if isinstance(v, (list, tuple)):
        if len(v) > _EXPR_MAX_SEQ:
            raise _ExprError("sequence_too_large")
        return [_expr_guard_value(x) for x in v]
    if isinstance(v, (set, frozenset)):
        if len(v) > _EXPR_MAX_SEQ:
            raise _ExprError("sequence_too_large")
        return [_expr_guard_value(x) for x in v]
    if isinstance(v, dict):
        if len(v) > _EXPR_MAX_SEQ:
            raise _ExprError("mapping_too_large")
        out = {}
        for k, x in v.items():
            if not isinstance(k, (str, int, float, bool)) and k is not None:
                raise _ExprError("mapping_key_forbidden")
            out[str(k)] = _expr_guard_value(x)
        return out
    raise _ExprError("unsupported_type:%s" % type(v).__name__)


def _expr_validate(tree: ast.AST, env: dict) -> None:
    count = 0
    for n in ast.walk(tree):
        count += 1
        if count > _EXPR_MAX_AST_NODES:
            raise _ExprError("too_many_nodes")
        if not isinstance(n, _EXPR_NODE_TYPES):
            raise _ExprError("ast_forbidden:%s" % type(n).__name__)
        if isinstance(n, ast.Name):
            i = n.id
            if i.startswith("_"):
                raise _ExprError("forbidden_name:%s" % i)
            if i not in env and i not in ("True", "False", "None") and i not in _EXPR_ALLOWED_CALLS:
                raise _ExprError("name_not_allowed:%s" % i)
        elif isinstance(n, ast.Attribute):
            if n.attr.startswith("_"):
                raise _ExprError("forbidden_attr:%s" % n.attr)
            # 메서드 호출은 _EXPR_ALLOWED_METHODS 로 런타임 검사(밑줄만 아니면 속성 구문 자체는
            # 허용해 dict 필드 접근 user.name 을 지원한다 — 런타임엔 dict 키 조회만 허용).
        elif isinstance(n, ast.Constant):
            v = n.value
            if not (v is None or isinstance(v, (bool, int, float, str))):
                raise _ExprError("constant_forbidden:%s" % type(v).__name__)
            if isinstance(v, str) and len(v) > _EXPR_MAX_STR:
                raise _ExprError("constant_too_large")
        elif isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                if n.func.id.startswith("_"):
                    raise _ExprError("forbidden_name:%s" % n.func.id)
                if n.func.id not in _EXPR_ALLOWED_CALLS:
                    raise _ExprError("call_not_allowed:%s" % n.func.id)
            elif isinstance(n.func, ast.Attribute):
                if n.func.attr.startswith("_") or n.func.attr not in _EXPR_ALLOWED_METHODS:
                    raise _ExprError("method_not_allowed:%s" % n.func.attr)
            else:
                raise _ExprError("call_not_allowed")
            for a in n.args:
                if isinstance(a, ast.Starred):
                    raise _ExprError("starred_not_allowed")
            for kw in n.keywords:
                if kw.arg is None or kw.arg.startswith("_"):
                    raise _ExprError("keyword_not_allowed")


def _expr_eval(node: ast.AST, env: dict, depth: int = 0) -> Any:
    if depth > _EXPR_MAX_DEPTH:
        raise _ExprError("too_deep")
    if isinstance(node, ast.Expression):
        return _expr_eval(node.body, env, depth + 1)
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, bool) or v is None or isinstance(v, str):
            return v
        if isinstance(v, (int, float)):
            return _expr_guard_value(v)
        raise _ExprError("constant_forbidden:%s" % type(v).__name__)
    if isinstance(node, ast.Name):
        i = node.id
        if i.startswith("_"):
            raise _ExprError("forbidden_name:%s" % i)
        if i in env:
            return _expr_guard_value(env[i])
        if i == "True":
            return True
        if i == "False":
            return False
        if i == "None":
            return None
        raise _ExprError("name_not_allowed:%s" % i)
    if isinstance(node, ast.Attribute):
        # 허용: dict 필드 접근만 (user.name). 그 외 임의 객체 속성은 금지(dict 키만 조회).
        if node.attr.startswith("_"):
            raise _ExprError("forbidden_attr:%s" % node.attr)
        base = _expr_eval(node.value, env, depth + 1)
        if isinstance(base, dict) and node.attr in base:
            return _expr_guard_value(base[node.attr])
        raise _ExprError("attribute_not_allowed:%s" % node.attr)
    if isinstance(node, ast.BinOp):
        a = _expr_eval(node.left, env, depth + 1)
        b = _expr_eval(node.right, env, depth + 1)
        op = node.op
        try:
            if isinstance(op, ast.Add):
                r = a + b
            elif isinstance(op, ast.Sub):
                r = a - b
            elif isinstance(op, ast.Mult):
                if isinstance(a, str) and isinstance(b, int) and abs(b) > _EXPR_MAX_STR:
                    raise _ExprError("string_too_large")
                if isinstance(b, str) and isinstance(a, int) and abs(a) > _EXPR_MAX_STR:
                    raise _ExprError("string_too_large")
                r = a * b
            elif isinstance(op, ast.Div):
                r = a / b
            elif isinstance(op, ast.FloorDiv):
                r = a // b
            elif isinstance(op, ast.Mod):
                r = a % b
            elif isinstance(op, ast.Pow):
                if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                    raise _ExprError("pow_type_forbidden")
                if isinstance(b, bool) or isinstance(a, bool):
                    raise _ExprError("pow_type_forbidden")
                if abs(b) > 24 or abs(a) > 10 ** 9:
                    raise _ExprError("pow_too_large")
                r = a ** b
            else:
                raise _ExprError("operator_not_allowed:%s" % type(op).__name__)
        except _ExprError:
            raise
        except ZeroDivisionError as e:
            raise _ExprError("division_by_zero") from e
        except (TypeError, OverflowError, ValueError) as e:
            raise _ExprError("eval_error:%s" % type(e).__name__) from e
        if isinstance(r, complex):
            raise _ExprError("complex_result")
        return _expr_guard_value(r)
    if isinstance(node, ast.UnaryOp):
        v = _expr_eval(node.operand, env, depth + 1)
        if isinstance(node.op, ast.UAdd):
            return _expr_guard_value(+v)
        if isinstance(node.op, ast.USub):
            return _expr_guard_value(-v)
        if isinstance(node.op, ast.Not):
            return not v
        raise _ExprError("operator_not_allowed:%s" % type(node.op).__name__)
    if isinstance(node, ast.BoolOp):
        is_and = isinstance(node.op, ast.And)
        if not is_and and not isinstance(node.op, ast.Or):
            raise _ExprError("operator_not_allowed:%s" % type(node.op).__name__)
        last: Any = None
        for sub in node.values:
            last = _expr_eval(sub, env, depth + 1)
            if is_and and not last:
                return last
            if (not is_and) and last:
                return last
        return last
    if isinstance(node, ast.Compare):
        left = _expr_eval(node.left, env, depth + 1)
        for op, comp in zip(node.ops, node.comparators):
            right = _expr_eval(comp, env, depth + 1)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.In):
                if isinstance(right, str) and len(str(left)) > 10000:
                    raise _ExprError("in_operand_too_large")
                ok = left in right
            elif isinstance(op, ast.NotIn):
                ok = left not in right
            elif isinstance(op, ast.Is):
                ok = left is right
            elif isinstance(op, ast.IsNot):
                ok = left is not right
            else:
                raise _ExprError("operator_not_allowed:%s" % type(op).__name__)
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        test = _expr_eval(node.test, env, depth + 1)
        return _expr_eval(node.body if test else node.orelse, env, depth + 1)
    if isinstance(node, ast.Subscript):
        cont = _expr_eval(node.value, env, depth + 1)
        idx = _expr_eval(node.slice, env, depth + 1)
        if not isinstance(cont, (list, tuple, str, dict)):
            raise _ExprError("subscript_not_allowed")
        if isinstance(cont, dict):
            if idx is None or isinstance(idx, (str, int, float, bool)):
                try:
                    return _expr_guard_value(cont[idx])
                except KeyError as e:
                    raise _ExprError("key_not_found") from e
            raise _ExprError("bad_index")
        if isinstance(idx, int) and not isinstance(idx, bool):
            if abs(idx) > 100000:
                raise _ExprError("index_too_large")
        elif not isinstance(idx, slice):
            raise _ExprError("bad_index")
        try:
            return _expr_guard_value(cont[idx])
        except (IndexError, TypeError) as e:
            raise _ExprError("index_error") from e
    if isinstance(node, ast.Slice):
        return slice(_expr_eval(node.lower, env, depth + 1) if node.lower is not None else None,
                     _expr_eval(node.upper, env, depth + 1) if node.upper is not None else None,
                     _expr_eval(node.step, env, depth + 1) if node.step is not None else None)
    if isinstance(node, ast.List):
        return [_expr_eval(x, env, depth + 1) for x in node.elts][:_EXPR_MAX_SEQ]
    if isinstance(node, ast.Tuple):
        return tuple(_expr_eval(x, env, depth + 1) for x in node.elts)[:_EXPR_MAX_SEQ]
    if isinstance(node, ast.Set):
        vals = [_expr_eval(x, env, depth + 1) for x in node.elts][:_EXPR_MAX_SEQ]
        try:
            return list({_expr_guard_value(x) if not isinstance(x, (list, dict)) else compact_json(x) for x in vals})
        except TypeError as e:
            raise _ExprError("unhashable_set_item") from e
    if isinstance(node, ast.Dict):
        out_dict: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            if k is None:
                raise _ExprError("dict_unpack_forbidden")
            kv = _expr_eval(k, env, depth + 1)
            if not isinstance(kv, (str, int, float, bool)) and kv is not None:
                raise _ExprError("dict_key_forbidden")
            out_dict[str(kv)] = _expr_eval(v, env, depth + 1)
        if len(out_dict) > _EXPR_MAX_SEQ:
            raise _ExprError("mapping_too_large")
        return out_dict
    if isinstance(node, ast.Call):
        args = []
        for a in node.args:
            if isinstance(a, ast.Starred):
                raise _ExprError("starred_not_allowed")
            args.append(_expr_eval(a, env, depth + 1))
        kwargs: dict[str, Any] = {}
        for kw in node.keywords:
            if kw.arg is None or kw.arg.startswith("_"):
                raise _ExprError("keyword_not_allowed")
            kwargs[kw.arg] = _expr_eval(kw.value, env, depth + 1)
        fn = node.func
        try:
            if isinstance(fn, ast.Name):
                name = fn.id
                if name.startswith("_"):
                    raise _ExprError("forbidden_name:%s" % name)
                func = _EXPR_ALLOWED_CALLS.get(name)
                if func is None:
                    raise _ExprError("call_not_allowed:%s" % name)
                r = func(*args, **kwargs)
                return _expr_guard_value(r)
            if isinstance(fn, ast.Attribute):
                attr = fn.attr
                if attr.startswith("_"):
                    raise _ExprError("forbidden_attr:%s" % attr)
                if attr not in _EXPR_ALLOWED_METHODS:
                    raise _ExprError("method_not_allowed:%s" % attr)
                base = _expr_eval(fn.value, env, depth + 1)
                if not isinstance(base, (str, list, tuple, dict)):
                    raise _ExprError("method_not_allowed:%s" % attr)
                method = getattr(base, attr, None)
                if method is None or not callable(method):
                    raise _ExprError("method_missing:%s" % attr)
                r = method(*args, **kwargs)
                return _expr_guard_value(r)
            raise _ExprError("call_not_allowed")
        except _ExprError:
            raise
        except Exception as e:  # noqa: BLE001 — 함수 인자/타입 오류는 표현식 오류로
            raise _ExprError("eval_error:%s:%s" % (type(e).__name__, str(e)[:80])) from e
    raise _ExprError("ast_forbidden:%s" % type(node).__name__)


def _safe_eval_expr(expr: Any, env: Optional[dict] = None) -> Any:
    """허용목록 AST 만 평가한다. 금지 구문은 NonRetryableError('safe_eval_blocked:...')."""
    if not isinstance(expr, str) or not expr.strip():
        raise NonRetryableError("expr_required")
    if len(expr) > _EXPR_MAX_LEN:
        raise NonRetryableError("expr_too_long:%d>%d" % (len(expr), _EXPR_MAX_LEN))
    env = env if isinstance(env, dict) else {}
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as e:
        raise NonRetryableError("expr_syntax_error:%s" % (e.msg or "syntax")) from e
    except (ValueError, MemoryError, RecursionError) as e:
        raise NonRetryableError("expr_parse_error:%s" % type(e).__name__) from e
    try:
        _expr_validate(tree, env)
        val = _expr_eval(tree, env)
    except _ExprError as e:
        raise NonRetryableError("safe_eval_blocked:%s" % e) from e
    except RecursionError as e:
        raise NonRetryableError("safe_eval_blocked:too_deep") from e
    try:
        return _deep_plain(val)
    except Exception as e:  # noqa: BLE001
        raise NonRetryableError("expr_result_unserializable") from e


def _handle_safe_eval_expr(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    t0 = time.time()
    expr = payload.get("expr")
    if not isinstance(expr, str) or not expr.strip():
        raise NonRetryableError("expr_required")
    env = payload.get("vars")
    if env is None:
        env = payload.get("context")
    if env is None:
        env = payload.get("data")
    if env is None:
        env = {}
    if not isinstance(env, dict):
        raise NonRetryableError("expr_vars_must_be_object")
    if len(compact_json(env).encode("utf-8")) > 256 * 1024:
        raise NonRetryableError("expr_vars_too_large")
    val = _safe_eval_expr(expr, env)
    return {
        "ok": True, "kind": "safe_eval_expr", "worker_id": ctx.worker_id, "node": ctx.node,
        "expr": expr, "result": val,
        "result_type": ("null" if val is None else "bool" if isinstance(val, bool)
                        else "number" if isinstance(val, (int, float)) else "string" if isinstance(val, str)
                        else "array" if isinstance(val, list) else "object" if isinstance(val, dict) else type(val).__name__),
        "elapsed_ms": round((time.time() - t0) * 1000, 2),
    }


# ---------------------------------------------------------------------------
# verify / multi_probe — 배치 HTTP 상태·헤더·지연·TLS 만료·리다이렉트·내용 검증
# ---------------------------------------------------------------------------
def _verify_one(ctx: JobContext, spec: dict, *, timeout: float, max_bytes: int,
                capture_tls: bool) -> dict:
    url = str(spec.get("url") or "").strip()
    if not url:
        raise NonRetryableError("verify_url_required")
    method = str(spec.get("method") or "GET").strip().upper()
    if method not in ("GET", "HEAD"):
        method = "GET"
    t0 = time.time()
    try:
        res = _ctx_fetch(ctx, url, timeout=timeout, max_bytes=max_bytes,
                         method=method, capture_tls=capture_tls)
    except SSRFBlocked:
        raise
    except JobCancelled:
        raise
    except Exception as e:  # noqa: BLE001 — 개별 URL 실패는 결과에 기록
        return {"url": url, "ok": False, "status": None,
                "ms": round((time.time() - t0) * 1000, 1),
                "error": "%s: %s" % (type(e).__name__, str(e)[:200])}
    ms = (time.time() - t0) * 1000.0
    body = res.get("body")
    if isinstance(body, str):
        text = body
    else:
        text = _decode_body(body or b"", res.get("content_type", ""))[0]
    checks: dict[str, Any] = {}
    checks_ok, base_checks = _run_light_checks(spec, int(res.get("status") or 0), text)
    checks.update(base_checks)
    ok = bool(checks_ok)
    if spec.get("not_contains") is not None:
        raw = spec.get("not_contains")
        items = raw if isinstance(raw, list) else [raw]
        res_map = {str(s): (str(s) not in text) for s in items}
        passed = all(res_map.values())
        checks["not_contains"] = {"passed": passed, "results": res_map}
        ok = ok and passed
    if isinstance(spec.get("headers"), dict) and spec["headers"]:
        got = {str(k).lower(): str(v) for k, v in (res.get("headers") or {}).items()}
        hres = {}
        for hname, hval in list(spec["headers"].items())[:30]:
            hn = str(hname).lower()
            present = hn in got
            if hval is None:
                passed = present
            elif isinstance(hval, bool):
                passed = present == hval
            else:
                hv = str(hval)
                passed = present and (got[hn] == hv or hv.lower() in got[hn].lower())
            hres[str(hname)] = {"passed": passed, "present": present,
                                "expected": hval, "actual": got.get(hn)}
        passed = all(v["passed"] for v in hres.values())
        checks["headers"] = {"passed": passed, "results": hres}
        ok = ok and passed
    if spec.get("max_ms") is not None:
        try:
            lim = float(spec["max_ms"])
        except (TypeError, ValueError):
            raise NonRetryableError("verify_bad_max_ms")
        passed = ms <= lim
        checks["max_ms"] = {"passed": passed, "limit": lim, "actual": round(ms, 1)}
        ok = ok and passed
    tls = res.get("tls")
    if spec.get("min_tls_days") is not None:
        try:
            lim_days = int(spec["min_tls_days"])
        except (TypeError, ValueError):
            raise NonRetryableError("verify_bad_min_tls_days")
        days = (tls or {}).get("days_left") if isinstance(tls, dict) else None
        passed = days is not None and days >= lim_days
        checks["min_tls_days"] = {"passed": passed, "limit": lim_days, "actual": days,
                                  "reason": None if days is not None else "no_tls_info"}
        ok = ok and passed
    if spec.get("final_url_contains"):
        passed = str(spec["final_url_contains"]) in str(res.get("final_url") or "")
        checks["final_url_contains"] = {"passed": passed, "expected": spec["final_url_contains"],
                                        "actual": res.get("final_url")}
        ok = ok and passed
    if spec.get("max_redirects") is not None:
        try:
            lim_r = int(spec["max_redirects"])
        except (TypeError, ValueError):
            raise NonRetryableError("verify_bad_max_redirects")
        nr = len(res.get("redirects") or [])
        passed = nr <= lim_r
        checks["max_redirects"] = {"passed": passed, "limit": lim_r, "actual": nr}
        ok = ok and passed
    out_item: dict[str, Any] = {
        "url": url, "final_url": res.get("final_url", url), "status": res.get("status"),
        "ok": bool(ok), "ms": round(ms, 1),
        "content_type": res.get("content_type", ""),
        "bytes_read": len(res.get("body") or b"") if not isinstance(res.get("body"), str) else len(res.get("body") or ""),
        "redirects": len(res.get("redirects") or []),
        "redirect_chain": [{"status": r.get("status"), "to": r.get("to")} for r in (res.get("redirects") or [])][:5],
    }
    if isinstance(tls, dict):
        out_item["tls_days_left"] = tls.get("days_left")
        out_item["tls_not_after"] = tls.get("not_after")
    if res.get("truncated"):
        out_item["truncated"] = True
    if checks:
        out_item["checks"] = checks
    return out_item


def _handle_verify(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    t0 = time.time()
    raw_urls = payload.get("urls")
    if raw_urls is None and payload.get("url") is not None:
        raw_urls = [payload.get("url")]
    if isinstance(raw_urls, str):
        raw_urls = [raw_urls]
    if not isinstance(raw_urls, list) or not raw_urls:
        raise NonRetryableError("verify_urls_required")
    if len(raw_urls) > 50:
        raise NonRetryableError("verify_too_many_urls:%d>50" % len(raw_urls))
    timeout = _clamp_float(payload.get("timeout_s"), 1.0, 30.0, ctx.http_timeout)
    max_bytes = _clamp_int(payload.get("max_bytes"), 512, 512 * 1024, 64 * 1024)
    capture_tls = bool(payload.get("tls", True))
    results = []
    common_keys = ("expect_status", "contains", "not_contains", "json_path", "json_equals",
                   "headers", "max_ms", "min_tls_days", "final_url_contains", "max_redirects", "method")
    for item in raw_urls:
        if isinstance(item, str):
            spec: dict = {"url": item}
        elif isinstance(item, dict):
            spec = dict(item)
        else:
            raise NonRetryableError("verify_url_item_invalid")
        for k in common_keys:
            if k in payload and k not in spec:
                spec[k] = payload[k]
        results.append(_verify_one(ctx, spec, timeout=timeout, max_bytes=max_bytes,
                                   capture_tls=capture_tls))
    ok_count = sum(1 for r in results if r.get("ok"))
    out: dict[str, Any] = {
        "ok": ok_count == len(results), "kind": "verify", "worker_id": ctx.worker_id,
        "node": ctx.node, "total": len(results), "ok_count": ok_count,
        "failed_count": len(results) - ok_count, "results": results,
        "elapsed_ms": round((time.time() - t0) * 1000, 1),
    }
    return out


# ---------------------------------------------------------------------------
# rss_sitemap — RSS / Atom / sitemap.xml 파싱·정규화
# ---------------------------------------------------------------------------
def _xml_local(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].lower()


def _parse_xml_safe(text: str) -> ET.Element:
    if len(text) > 4 * 1024 * 1024:
        raise NonRetryableError("xml_too_large:%d" % len(text))
    head = text[:20000]
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", head, re.I):
        raise NonRetryableError("xml_dtd_forbidden")
    try:
        return ET.fromstring(text.strip())
    except ET.ParseError as e:
        raise NonRetryableError("xml_parse_error:%s" % str(e)[:120]) from e


def _iso_date(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    s = raw.strip()
    dt = None
    try:
        dt = email_utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        try:
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return s[:64]
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _xml_child_text(el: ET.Element, *names: str) -> Optional[str]:
    want = {n.lower() for n in names}
    for ch in list(el):
        if _xml_local(ch.tag) in want:
            t = " ".join("".join(ch.itertext()).split())
            return t
    return None


def _xml_children(el: ET.Element, *names: str) -> list:
    want = {n.lower() for n in names}
    return [ch for ch in list(el) if _xml_local(ch.tag) in want]


def _handle_rss_sitemap(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    t0 = time.time()
    url = payload.get("url")
    meta: dict[str, Any] = {}
    if url:
        timeout = _clamp_float(payload.get("timeout_s"), 1.0, 30.0, ctx.http_timeout)
        max_bytes = _clamp_int(payload.get("max_bytes"), 1024, 2 * 1024 * 1024, 1024 * 1024)
        res = _ctx_fetch(ctx, str(url), timeout=timeout, max_bytes=max_bytes)
        body = res.get("body") or b""
        if isinstance(body, str):
            text = body
        else:
            text, _ = _decode_body(body, res.get("content_type", ""))
        meta = {"url": str(url), "final_url": res.get("final_url"), "status": res.get("status"),
                "content_type": res.get("content_type"), "bytes_read": len(body) if not isinstance(body, str) else len(body),
                "truncated": bool(res.get("truncated"))}
        http_ok = 200 <= int(res.get("status") or 0) < 300
    else:
        text = _payload_text(payload, "xml", "content", "text")
        if text is None:
            raise NonRetryableError("rss_sitemap_requires_url_or_xml")
        http_ok = True
    root = _parse_xml_safe(text)
    rname = _xml_local(root.tag)
    limit = _clamp_int(payload.get("limit"), 1, 1000, 50)
    out: dict[str, Any] = {"ok": True, "kind": "rss_sitemap", "worker_id": ctx.worker_id,
                           "node": ctx.node, "elapsed_ms": 0.0}
    out.update(meta)
    items: list[dict] = []
    feed_type = "unknown"
    if rname in ("rss", "rdf"):
        feed_type = "rss"
        channels = _xml_children(root, "channel")
        ch = channels[0] if channels else root
        out["title"] = _xml_child_text(ch, "title")
        out["link"] = _xml_child_text(ch, "link")
        out["description"] = (_xml_child_text(ch, "description") or "")[:1000]
        out["updated"] = _iso_date(_xml_child_text(ch, "lastBuildDate", "pubDate"))
        raw_items = _xml_children(ch, "item")
        for it in raw_items[:limit]:
            cats = [(c.text or "").strip() for c in _xml_children(it, "category")][:20]
            enc = _xml_children(it, "enclosure")
            item = {
                "title": (_xml_child_text(it, "title") or "")[:500],
                "link": _xml_child_text(it, "link"),
                "guid": _xml_child_text(it, "guid"),
                "published": _iso_date(_xml_child_text(it, "pubDate")),
                "description": (_xml_child_text(it, "description") or "")[:1000],
                "author": _xml_child_text(it, "author", "creator") or None,
                "categories": cats,
            }
            if enc:
                item["enclosure"] = {"url": enc[0].attrib.get("url"), "type": enc[0].attrib.get("type")}
            items.append(item)
        out["count"] = len(raw_items)
        out["items_truncated"] = len(raw_items) > limit
    elif rname == "feed":
        feed_type = "atom"
        out["title"] = _xml_child_text(root, "title")
        alt = None
        for lk in _xml_children(root, "link"):
            if (lk.attrib.get("rel") or "alternate") == "alternate" and lk.attrib.get("href"):
                alt = lk.attrib.get("href")
                break
        out["link"] = alt or _xml_child_text(root, "link")
        out["description"] = (_xml_child_text(root, "subtitle") or "")[:1000]
        out["updated"] = _iso_date(_xml_child_text(root, "updated") or _xml_child_text(root, "published"))
        raw_items = _xml_children(root, "entry")
        for it in raw_items[:limit]:
            link = None
            for lk in _xml_children(it, "link"):
                if (lk.attrib.get("rel") or "alternate") == "alternate" and lk.attrib.get("href"):
                    link = lk.attrib.get("href")
                    break
            if link is None:
                lks = _xml_children(it, "link")
                link = lks[0].attrib.get("href") if lks else None
            cats = []
            for c in _xml_children(it, "category"):
                term = c.attrib.get("term") or (c.text or "")
                if term:
                    cats.append(term.strip())
            authors = _xml_children(it, "author")
            author = None
            if authors:
                author = _xml_child_text(authors[0], "name") or "".join(authors[0].itertext()).strip() or None
            items.append({
                "title": (_xml_child_text(it, "title") or "")[:500],
                "link": link,
                "id": _xml_child_text(it, "id"),
                "published": _iso_date(_xml_child_text(it, "published") or _xml_child_text(it, "updated")),
                "updated": _iso_date(_xml_child_text(it, "updated")),
                "summary": (_xml_child_text(it, "summary") or "")[:1000],
                "content": (_xml_child_text(it, "content") or "")[:1000] or None,
                "author": author,
                "categories": cats[:20],
            })
        out["count"] = len(raw_items)
        out["items_truncated"] = len(raw_items) > limit
    elif rname in ("urlset", "sitemapindex"):
        feed_type = rname
        locs = _xml_children(root, "url") if rname == "urlset" else _xml_children(root, "sitemap")
        for it in locs[:limit]:
            loc = _xml_child_text(it, "loc")
            if rname == "urlset":
                items.append({
                    "loc": loc,
                    "lastmod": _iso_date(_xml_child_text(it, "lastmod")),
                    "changefreq": _xml_child_text(it, "changefreq"),
                    "priority": _xml_child_text(it, "priority"),
                })
            else:
                items.append({"loc": loc, "lastmod": _iso_date(_xml_child_text(it, "lastmod"))})
        out["count"] = len(locs)
        out["items_truncated"] = len(locs) > limit
    else:
        raise NonRetryableError("rss_sitemap_unrecognized_root:%s" % rname[:40])
    out["feed_type"] = feed_type
    out["items"] = items
    out["ok"] = bool(http_ok)
    out["elapsed_ms"] = round((time.time() - t0) * 1000, 1)
    return out


# ---------------------------------------------------------------------------
# extract / html_extract — HTML·XML·JSON·텍스트 구조화 추출
# ---------------------------------------------------------------------------
_BLOCK_TAGS = frozenset({
    "p", "div", "br", "li", "ul", "ol", "tr", "td", "th", "table", "thead", "tbody",
    "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "header", "footer",
    "nav", "aside", "main", "blockquote", "pre", "form", "fieldset", "figure",
    "figcaption", "dl", "dt", "dd", "hr",
})
_SKIP_TEXT_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
_VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input",
                        "link", "meta", "param", "source", "track", "wbr"})
_ATTR_EXPR_RE = re.compile(r"^([#.][\w-]+|\[[^\]]+\])*$")


class _SelectorCompounds:
    """아주 단순한 CSS 유사 선택자: 'div.card > span.price[data-x="1"]' 대신 공백 후손만."""

    def __init__(self, selector: str) -> None:
        if not isinstance(selector, str) or not selector.strip():
            raise NonRetryableError("extract_bad_selector")
        if len(selector) > 120:
            raise NonRetryableError("extract_selector_too_long")
        self.parts = selector.strip().split()
        if len(self.parts) > 4:
            raise NonRetryableError("extract_selector_too_deep")
        self.compounds = [self._parse_compound(p) for p in self.parts]

    @staticmethod
    def _parse_compound(text: str) -> dict:
        m = re.match(r"^([A-Za-z][A-Za-z0-9-]*|\*)?", text)
        if not m:
            raise NonRetryableError("extract_bad_selector:%s" % text[:40])
        tag = (m.group(1) or "*").lower()
        rest = text[m.end():]
        if rest and not _ATTR_EXPR_RE.match(rest):
            raise NonRetryableError("extract_bad_selector:%s" % text[:40])
        ids, classes, attrs = [], [], []
        for tok in re.finditer(r"#([\w-]+)|\.([\w-]+)|\[([^\]]+)\]", rest):
            if tok.group(1):
                ids.append(tok.group(1))
            elif tok.group(2):
                classes.append(tok.group(2))
            else:
                expr = tok.group(3).strip()
                am = re.match(r"^([\w:-]+)\s*(?:([*^$|~]?=)\s*(.*))?$", expr)
                if not am:
                    raise NonRetryableError("extract_bad_attr_selector:%s" % expr[:40])
                aname = am.group(1).lower()
                op = am.group(2) or ""
                aval = am.group(3)
                if aval is not None:
                    aval = aval.strip()
                    if len(aval) >= 2 and aval[0] == aval[-1] and aval[0] in ("'", '"'):
                        aval = aval[1:-1]
                attrs.append((aname, op, aval))
        return {"tag": tag, "ids": ids, "classes": classes, "attrs": attrs}

    def match_compound(self, idx: int, tag: str, attrs: dict) -> bool:
        c = self.compounds[idx]
        if c["tag"] != "*" and c["tag"] != tag:
            return False
        for i in c["ids"]:
            if attrs.get("id") != i:
                return False
        if c["classes"]:
            have = set((attrs.get("class") or "").split())
            if not all(cl in have for cl in c["classes"]):
                return False
        for aname, op, aval in c["attrs"]:
            if aname not in attrs:
                return False
            if op:
                got = attrs.get(aname) or ""
                if op == "=" and got != aval:
                    return False
                if op == "*=" and (aval or "") not in got:
                    return False
                if op == "^=" and not got.startswith(aval or ""):
                    return False
                if op == "$=" and not got.endswith(aval or ""):
                    return False
                if op == "~=" and (aval or "") not in got.split():
                    return False
                if op == "|=" and not (got == aval or got.startswith((aval or "") + "-")):
                    return False
        return True


class _ExtractParser(HTMLParser):
    """HTML 구조 추출: title/h1-h6/meta/canonical/links/json-ld/clean text/선택자."""

    def __init__(self, selectors: Optional[list] = None, max_links: int = 50) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self.lang: Optional[str] = None
        self.meta: dict[str, str] = {}
        self.canonical: Optional[str] = None
        self.headings: dict[str, list[str]] = {t: [] for t in ("h1", "h2", "h3", "h4", "h5", "h6")}
        self._h_tag: Optional[str] = None
        self._h_parts: list[str] = []
        self.links: list[dict] = []
        self._link: Optional[dict] = None
        self.link_count = 0
        self._max_links = max_links
        self.text_parts: list[str] = []
        self._skip_depth = 0
        self._in_ld = False
        self._ld_parts: list[str] = []
        self.json_ld: list[Any] = []
        self._stack: list[dict] = []
        # 선택자 상태
        self.selectors: list[dict] = []
        for s in selectors or []:
            if not isinstance(s, dict) or not s.get("name") or not s.get("selector"):
                raise NonRetryableError("extract_selector_spec_invalid")
            self.selectors.append({
                "name": str(s["name"])[:60],
                "chain": _SelectorCompounds(str(s["selector"])),
                "attr": (str(s["attr"]) if s.get("attr") else None),
                "limit": _clamp_int(s.get("limit"), 1, 200, 25),
                "regex": (str(s["regex"]) if s.get("regex") else None),
                "results": [],
                "count": 0,
            })
        self._sel_top = [0] * len(self.selectors)

    def _push_nl(self) -> None:
        if self.text_parts and self.text_parts[-1] not in ("\n",):
            self.text_parts.append("\n")
        elif not self.text_parts:
            self.text_parts.append("\n")

    def _handle_start(self, tag: str, attrs_list: list) -> None:
        tag = tag.lower()
        attrs = {}
        for k, v in attrs_list:
            kl = str(k).lower()
            if kl not in attrs:
                attrs[kl] = "" if v is None else str(v)
        if tag == "html" and attrs.get("lang") and self.lang is None:
            self.lang = attrs["lang"][:40]
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (attrs.get("property") or attrs.get("name") or attrs.get("http-equiv") or "").strip().lower()
            content = attrs.get("content")
            if key and content is not None and key not in self.meta and len(self.meta) < 150:
                self.meta[key[:80]] = content[:1000]
        elif tag == "link":
            rel = (attrs.get("rel") or "").lower().split()
            if "canonical" in rel and attrs.get("href") and self.canonical is None:
                self.canonical = attrs["href"][:1000]
        elif tag == "a":
            if self._link is None and attrs.get("href"):
                self._link = {"href": attrs["href"].strip()[:1000],
                              "rel": (attrs.get("rel") or "")[:80], "parts": []}
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._h_tag = tag
            self._h_parts = []
        elif tag == "script":
            if "ld+json" in (attrs.get("type") or "").lower():
                self._in_ld = True
                self._ld_parts = []
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
        if tag in _BLOCK_TAGS:
            self._push_nl()
        # 선택자 매칭 상태
        levels = [0] * len(self.selectors)
        matched = []
        for si, sel in enumerate(self.selectors):
            top = self._sel_top[si]
            chain_obj = sel["chain"]
            ncomp = len(chain_obj.compounds)
            # 조상이 이미 체인을 완성했으면 이 요소부터 새 매칭을 시작한다(중첩 매칭 허용).
            lvl = 0 if top >= ncomp else top
            if lvl < ncomp and chain_obj.match_compound(lvl, tag, attrs):
                lvl += 1
            levels[si] = lvl
            if lvl == ncomp:
                matched.append(si)
        self._stack.append({"tag": tag, "attrs": attrs, "levels": levels,
                            "matched": matched, "text_start": len(self.text_parts),
                            "prev_top": list(self._sel_top)})
        for si, lvl in enumerate(levels):
            if lvl > self._sel_top[si]:
                self._sel_top[si] = lvl

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self._handle_start(tag, attrs)
        if tag.lower() in _VOID_TAGS:
            self._handle_end(tag)

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self._handle_start(tag, attrs)
        self._handle_end(tag)

    def _handle_end(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        if tag == "a" and self._link is not None:
            self.links.append({"href": self._link["href"], "rel": self._link["rel"],
                               "text": " ".join(" ".join(self._link["parts"]).split())[:300]})
            self.link_count += 1
            self._link = None
        if tag == self._h_tag and self._h_tag is not None:
            txt = " ".join(" ".join(self._h_parts).split())[:300]
            if txt and len(self.headings[self._h_tag]) < 50:
                self.headings[self._h_tag].append(txt)
            self._h_tag = None
            self._h_parts = []
        if tag == "script" and self._in_ld:
            raw = "".join(self._ld_parts).strip()
            if raw and len(self.json_ld) < 5:
                try:
                    val = json.loads(raw)
                    self.json_ld.append(_trim_json(val, 4000, 0))
                except ValueError:
                    self.json_ld.append({"raw": raw[:1000]})
            self._in_ld = False
            self._ld_parts = []
        if tag in _SKIP_TEXT_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag in _BLOCK_TAGS:
            self._push_nl()
        # 스택에서 이 태그까지 pop(불일치 HTML 관대 처리)
        idx = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag:
                idx = i
                break
        if idx is None:
            return
        while len(self._stack) > idx:
            fr = self._stack.pop()
            self._sel_top = fr["prev_top"]
            for si in fr["matched"]:
                sel = self.selectors[si]
                if sel["count"] >= sel["limit"]:
                    continue
                raw_text = "".join(self.text_parts[fr["text_start"]:])
                txt = " ".join(raw_text.split())[:500]
                if sel["attr"]:
                    val = fr["attrs"].get(sel["attr"].lower(), "")
                    val = val[:500]
                    if sel["regex"]:
                        try:
                            mm = re.search(sel["regex"], val)
                        except re.error:
                            raise NonRetryableError("extract_selector_bad_regex")
                        val = (mm.group(0) if mm else "")
                    sel["results"].append(val)
                else:
                    item = {"text": txt,
                            "attrs": {k[:40]: v[:300] for k, v in list(fr["attrs"].items())[:12]}}
                    if sel["regex"]:
                        try:
                            mm = re.search(sel["regex"], txt)
                        except re.error:
                            raise NonRetryableError("extract_selector_bad_regex")
                        item["regex_match"] = mm.group(0) if mm else None
                    sel["results"].append(item)
                sel["count"] += 1

    def handle_endtag(self, tag: str) -> None:
        self._handle_end(tag)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_ld:
            self._ld_parts.append(data)
        if self._link is not None:
            self._link["parts"].append(data)
        if self._h_tag is not None:
            self._h_parts.append(data)
        if self._skip_depth == 0:
            self.text_parts.append(data)

    def clean_text(self) -> str:
        raw = "".join(self.text_parts)
        lines = []
        for line in raw.split("\n"):
            line = re.sub(r"[ \t\r\f\v\u00a0]+", " ", line).strip()
            if line:
                lines.append(line)
        # 중복 빈 줄 제거(이미 빈 줄 제외)
        return "\n".join(lines)


def _trim_json(v: Any, str_limit: int = 2000, depth: int = 0) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return v if len(v) <= str_limit else v[:str_limit] + "...[truncated]"
    if isinstance(v, list):
        if depth >= 4:
            return "[...%d items]" % len(v)
        out = [_trim_json(x, str_limit, depth + 1) for x in v[:50]]
        if len(v) > 50:
            out.append("...[%d more]" % (len(v) - 50))
        return out
    if isinstance(v, dict):
        if depth >= 4:
            return "{...%d keys}" % len(v)
        outd = {}
        for k, x in list(v.items())[:50]:
            outd[str(k)[:80]] = _trim_json(x, str_limit, depth + 1)
        if len(v) > 50:
            outd["..."] = "%d more keys" % (len(v) - 50)
        return outd
    return str(v)[:str_limit]


def _regex_flags(spec: Any) -> int:
    flags = 0
    s = str(spec or "")
    if "i" in s:
        flags |= re.IGNORECASE
    if "m" in s:
        flags |= re.MULTILINE
    if "s" in s:
        flags |= re.DOTALL
    return flags


def _apply_regex_fields(rules: Any, text: str) -> dict:
    """rules: {name: pattern} 또는 {name: {pattern, group, all, flags}} 또는 list."""
    out: dict[str, Any] = {}
    if not rules:
        return out
    items: list[tuple[str, Any]] = []
    if isinstance(rules, dict):
        items = [(str(k), v) for k, v in list(rules.items())[:50]]
    elif isinstance(rules, list):
        for r in rules[:50]:
            if isinstance(r, dict) and r.get("name") and r.get("pattern") is not None:
                items.append((str(r["name"]), r))
    for name, spec in items:
        if isinstance(spec, str):
            spec = {"pattern": spec}
        if not isinstance(spec, dict):
            raise NonRetryableError("extract_regex_spec_invalid:%s" % name[:40])
        pat = spec.get("pattern")
        if not isinstance(pat, str) or not pat or len(pat) > 300:
            raise NonRetryableError("extract_regex_pattern_invalid:%s" % name[:40])
        try:
            rx = re.compile(pat, _regex_flags(spec.get("flags")))
        except re.error as e:
            raise NonRetryableError("extract_regex_compile_error:%s" % str(e)[:80]) from e
        grp = _clamp_int(spec.get("group"), 0, 20, 1 if rx.groups else 0)
        source = text[:300000]
        if spec.get("all"):
            found = []
            for m in rx.finditer(source):
                try:
                    val = m.group(grp)
                except IndexError:
                    val = m.group(0)
                found.append(val[:500] if isinstance(val, str) else val)
                if len(found) >= 100:
                    break
            out[name] = found
        else:
            m = rx.search(source)
            val = None
            if m:
                try:
                    val = m.group(grp)
                except IndexError:
                    val = m.group(0)
            out[name] = (val[:500] if isinstance(val, str) else val)
    return out


def _extract_json_mode(text: str, payload: dict) -> dict:
    try:
        obj = json.loads(text)
    except ValueError as e:
        raise NonRetryableError("extract_json_parse_error:%s" % str(e)[:100]) from e
    out: dict[str, Any] = {"json_type": type(obj).__name__}
    if isinstance(obj, dict):
        out["keys"] = [str(k)[:100] for k in list(obj.keys())[:100]]
        out["length"] = len(obj)
    elif isinstance(obj, list):
        out["length"] = len(obj)
        ik = set()
        for it in obj[:30]:
            if isinstance(it, dict):
                ik.update(str(k) for k in it.keys())
        out["item_keys"] = sorted(ik)[:100]
    fields = payload.get("fields") if payload.get("fields") is not None else payload.get("json_fields")
    if isinstance(fields, dict):
        res: dict[str, Any] = {}
        for name, path in list(fields.items())[:100]:
            if isinstance(path, list):
                arr = []
                for p in path[:20]:
                    ex, val = _json_path_get(obj, str(p))
                    arr.append({"path": str(p), "exists": ex, "value": _trim_json(val) if ex else None})
                res[str(name)] = arr
            else:
                ex, val = _json_path_get(obj, str(path))
                res[str(name)] = {"exists": ex, "value": _trim_json(val) if ex else None}
        out["fields"] = res
    elif isinstance(fields, list):
        out["fields"] = {}
        for p in fields[:100]:
            ex, val = _json_path_get(obj, str(p))
            out["fields"][str(p)] = {"exists": ex, "value": _trim_json(val) if ex else None}
    if payload.get("array_path"):
        path = str(payload["array_path"])
        ex, arr = _json_path_get(obj, path)
        base = arr if (ex and isinstance(arr, list)) else []
        n = len(base)
        off = _clamp_int(payload.get("array_offset"), 0, max(0, n), 0)
        max_items = _clamp_int(payload.get("max_items"), 1, 500, 50)
        out["array"] = {"path": path, "length": n, "offset": off,
                        "items": [_trim_json(x) for x in base[off:off + max_items]]}
        out["array_truncated"] = (off + max_items) < n
    return out


def _extract_xml_mode(text: str, payload: dict) -> dict:
    root = _parse_xml_safe(text)

    def node(el: ET.Element, depth: int) -> dict:
        kids = list(el)
        d: dict[str, Any] = {"tag": _xml_local(el.tag), "text": " ".join("".join(el.itertext()).split())[:500]}
        if el.attrib:
            d["attrs"] = {str(k)[:60]: str(v)[:200] for k, v in list(el.attrib.items())[:12]}
        if kids and depth < 3:
            d["children"] = [node(c, depth + 1) for c in kids[:40]]
            if len(kids) > 40:
                d["children_more"] = len(kids) - 40
        elif kids:
            d["children_count"] = len(kids)
        return d

    out: dict[str, Any] = {"xml_root": node(root, 0)}
    rf = payload.get("regex_fields") or payload.get("xml_fields")
    if rf:
        out["regex_fields"] = _apply_regex_fields(rf, text)
    return out


def _handle_extract(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    t0 = time.time()
    url = payload.get("url")
    meta: dict[str, Any] = {}
    charset: Optional[str] = None
    if url:
        timeout = _clamp_float(payload.get("timeout_s"), 1.0, 30.0, ctx.http_timeout)
        max_bytes = _clamp_int(payload.get("max_bytes"), 1024, MAX_FETCH_BYTES, 1024 * 1024)
        res = _ctx_fetch(ctx, str(url), timeout=timeout, max_bytes=max_bytes)
        body = res.get("body") or b""
        if isinstance(body, str):
            text = body
            ctype = res.get("content_type", "") or ""
        else:
            text, charset = _decode_body(body, res.get("content_type", "") or "")
            ctype = res.get("content_type", "") or ""
        meta = {"url": str(url), "final_url": res.get("final_url"), "status": res.get("status"),
                "content_type": ctype, "bytes_read": len(body) if not isinstance(body, str) else len(body.encode("utf-8", "replace")),
                "truncated": bool(res.get("truncated"))}
        http_ok = 200 <= int(res.get("status") or 0) < 300
    else:
        text = _payload_text(payload, "html", "content", "body", "text")
        if text is None:
            raise NonRetryableError("extract_requires_url_or_html")
        ctype = ""
        http_ok = True
    max_text_chars = _clamp_int(payload.get("max_text_chars"), 1, 100000, 5000)
    max_links = _clamp_int(payload.get("max_links"), 0, 500, 50)
    itype = str(payload.get("input_type") or "auto").strip().lower()
    if itype not in ("auto", "html", "json", "xml", "text"):
        raise NonRetryableError("extract_bad_input_type:%s" % itype[:20])
    if itype == "auto":
        ctl = ctype.lower()
        head = text.lstrip()[:200].lower()
        if "json" in ctl or head.startswith("{") or head.startswith("["):
            itype = "json"
        elif "html" in ctl or head.startswith("<!doctype html") or head.startswith("<html"):
            itype = "html"
        elif "xml" in ctl or head.startswith("<?xml") or head.startswith("<rss") or head.startswith("<feed") or head.startswith("<urlset"):
            itype = "xml"
        elif head.startswith("<"):
            itype = "html"
        else:
            itype = "text"
    out: dict[str, Any] = {"ok": bool(http_ok), "kind": "extract", "worker_id": ctx.worker_id,
                           "node": ctx.node, "source_type": itype}
    out.update(meta)
    if charset:
        out["charset"] = charset
    if itype == "json":
        out.update(_extract_json_mode(text, payload))
    elif itype == "xml":
        out.update(_extract_xml_mode(text, payload))
    elif itype == "html":
        selectors = payload.get("selectors")
        if selectors is not None and not isinstance(selectors, list):
            raise NonRetryableError("extract_selectors_must_be_list")
        parser = _ExtractParser(selectors=selectors, max_links=max_links)
        try:
            parser.feed(text)
            parser.close()
        except NonRetryableError:
            raise
        except Exception as e:  # noqa: BLE001 — 깨진 HTML 관대 처리
            out["parse_warning"] = "%s: %s" % (type(e).__name__, str(e)[:120])
        base_url = str(meta.get("final_url") or url or "")
        links = []
        seen = set()
        for lk in parser.links:
            href = lk["href"]
            if not href or href.startswith(("javascript:", "data:", "mailto:", "tel:")):
                continue
            if base_url:
                resolved = urllib.parse.urljoin(base_url, href)
                if not resolved.lower().startswith(("http://", "https://")):
                    continue
            else:
                # 인라인 HTML(기준 URL 없음): 상대 경로는 그대로 둔다(앵커 # 제외).
                resolved = href
                if resolved.startswith("#"):
                    continue
            if resolved in seen:
                continue
            seen.add(resolved)
            if len(links) < max_links:
                links.append({"href": resolved[:1000], "text": lk["text"]})
        title = " ".join("".join(parser.title_parts).split())[:300]
        meta_d = parser.meta
        desc = (meta_d.get("description") or meta_d.get("og:description")
                or meta_d.get("twitter:description") or "")[:1000]
        og = {k: v[:1000] for k, v in meta_d.items() if k.startswith("og:") or k.startswith("twitter:")}
        canonical = urllib.parse.urljoin(base_url, parser.canonical) if parser.canonical else None
        clean = parser.clean_text()
        out.update({
            "title": title, "description": desc, "lang": parser.lang,
            "canonical": canonical, "og": og,
            "meta": {k: v[:500] for k, v in meta_d.items()},
            "headings": parser.headings,
            "links": links, "links_total": parser.link_count,
            "links_truncated": parser.link_count > max_links,
            "json_ld": parser.json_ld,
            "text": clean[:max_text_chars],
            "text_chars_total": len(clean),
            "text_truncated": len(clean) > max_text_chars,
            "word_count": len(re.findall(r"\S+", clean)),
        })
        if parser.selectors:
            out["selected"] = {s["name"]: s["results"] for s in parser.selectors}
        rf = payload.get("regex_fields")
        if rf:
            out["regex_fields"] = _apply_regex_fields(rf, clean)
    else:
        clean = re.sub(r"[ \t\r\f\v]+", " ", text).strip()
        out.update({"text": clean[:max_text_chars], "text_chars_total": len(clean),
                    "text_truncated": len(clean) > max_text_chars,
                    "word_count": len(re.findall(r"\S+", clean)),
                    "line_count": len([l for l in clean.split("\n") if l.strip()])})
        rf = payload.get("regex_fields")
        if rf:
            out["regex_fields"] = _apply_regex_fields(rf, clean)
    out["elapsed_ms"] = round((time.time() - t0) * 1000, 1)
    return out


# ---------------------------------------------------------------------------
# transform / batch_compute — 선언적 JSON/CSV/텍스트 변환 파이프라인
# ---------------------------------------------------------------------------
def _row_get(row: Any, path: Any) -> tuple[bool, Any]:
    if path is None:
        return True, row
    if isinstance(row, dict):
        return _json_path_get(row, str(path))
    return False, None


def _row_ensure_dict(row: Any) -> dict:
    if isinstance(row, dict):
        return dict(row)
    return {"value": row}


def _to_float(v: Any) -> Optional[float]:
    n = _expr_num(v)
    if isinstance(n, (int, float)) and not isinstance(n, bool):
        return float(n)
    return None


def _cmp_values(cmp_: str, val: Any, target: Any) -> bool:
    if cmp_ == "eq":
        return val == target
    if cmp_ == "ne":
        return val != target
    if cmp_ in ("gt", "gte", "lt", "lte"):
        a, b = _to_float(val), _to_float(target)
        if a is None or b is None:
            a, b = (val if isinstance(val, str) else None), (target if isinstance(target, str) else None)
            if a is None or b is None:
                return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[cmp_]
    if cmp_ in ("contains", "not_contains"):
        if isinstance(val, (list, tuple, set, dict)):
            ok = target in val
        else:
            ok = str(target) in str(val if val is not None else "")
        return ok if cmp_ == "contains" else not ok
    if cmp_ == "startswith":
        return isinstance(val, str) and val.startswith(str(target))
    if cmp_ == "endswith":
        return isinstance(val, str) and val.endswith(str(target))
    if cmp_ in ("in", "not_in"):
        try:
            ok = val in target
        except TypeError:
            ok = False
        return ok if cmp_ == "in" else not ok
    if cmp_ == "regex":
        try:
            return re.search(str(target), str(val if val is not None else "")) is not None
        except re.error as e:
            raise NonRetryableError("transform_bad_regex:%s" % str(e)[:80]) from e
    if cmp_ in ("exists", "not_null"):
        return val is not None
    if cmp_ == "missing":
        return val is None
    if cmp_ == "empty":
        return val in (None, "", [], {})
    if cmp_ == "nonempty":
        return val not in (None, "", [], {})
    if cmp_ == "between":
        if not isinstance(target, (list, tuple)) or len(target) != 2:
            raise NonRetryableError("transform_between_needs_pair")
        a = _to_float(val)
        lo, hi = _to_float(target[0]), _to_float(target[1])
        return a is not None and lo is not None and hi is not None and lo <= a <= hi
    raise NonRetryableError("transform_unknown_cmp:%s" % cmp_[:30])


def _cond_match(row: Any, cond: Any, depth: int = 0) -> bool:
    if depth > 10:
        raise NonRetryableError("transform_condition_too_deep")
    if isinstance(cond, bool):
        return cond
    if not isinstance(cond, dict):
        raise NonRetryableError("transform_bad_condition")
    if "all" in cond:
        return all(_cond_match(row, c, depth + 1) for c in (cond["all"] or []))
    if "any" in cond:
        return any(_cond_match(row, c, depth + 1) for c in (cond["any"] or []))
    if "not" in cond:
        return not _cond_match(row, cond["not"], depth + 1)
    if "expr" in cond:
        env = _row_ensure_dict(row)
        return bool(_safe_eval_expr(str(cond["expr"]), env))
    if "field" in cond:
        ex, val = _row_get(row, cond["field"])
        cmp_ = str(cond.get("cmp") or cond.get("op") or "eq").lower()
        return _cmp_values(cmp_, val if ex else None, cond.get("value"))
    raise NonRetryableError("transform_bad_condition")


def _transform_input(payload: dict) -> tuple[list, str]:
    if isinstance(payload.get("rows"), list):
        rows = list(payload["rows"])
        source = "rows"
    elif isinstance(payload.get("data"), list):
        rows = list(payload["data"])
        source = "data"
    elif isinstance(payload.get("data"), dict):
        rows = [payload["data"]]
        source = "data"
    elif isinstance(payload.get("csv"), str):
        csv_text = payload["csv"]
        if len(csv_text) > 1024 * 1024:
            raise NonRetryableError("transform_csv_too_large:%d" % len(csv_text))
        delim = str(payload.get("delimiter") or payload.get("csv_delimiter") or
                    ("," if csv_text.count(",") >= csv_text.count("\t") else "\t"))[:1] or ","
        has_header = payload.get("has_header", True)
        reader = csv.reader(io.StringIO(csv_text), delimiter=delim)
        all_rows = []
        try:
            for r in reader:
                all_rows.append(r)
                if len(all_rows) > _MAX_ROWS + 1:
                    raise NonRetryableError("transform_too_many_rows:%d" % _MAX_ROWS)
        except csv.Error as e:
            raise NonRetryableError("transform_csv_error:%s" % str(e)[:100]) from e
        rows = []
        if all_rows:
            if has_header:
                header = [h.lstrip("\ufeff").strip() or ("col%d" % (i + 1)) for i, h in enumerate(all_rows[0])]
                data_rows = all_rows[1:]
            else:
                header = ["col%d" % (i + 1) for i in range(len(all_rows[0]))]
                data_rows = all_rows
            seen: dict[str, int] = {}
            hdr: list[str] = []
            for h in header:
                if h in seen:
                    seen[h] += 1
                    hdr.append("%s_%d" % (h, seen[h]))
                else:
                    seen[h] = 1
                    hdr.append(h)
            for r in data_rows:
                d = {hdr[i]: (r[i] if i < len(r) else "") for i in range(len(hdr))}
                rows.append(d)
        source = "csv"
    elif isinstance(payload.get("jsonl"), str):
        rows = []
        for i, line in enumerate(payload["jsonl"].splitlines()):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except ValueError as e:
                raise NonRetryableError("transform_jsonl_parse_error:line%d" % (i + 1)) from e
            if len(rows) > _MAX_ROWS:
                raise NonRetryableError("transform_too_many_rows:%d" % _MAX_ROWS)
        source = "jsonl"
    elif isinstance(payload.get("lines"), list):
        rows = [{"line": str(x)[:_MAX_TEXT_FIELD], "index": i} for i, x in enumerate(payload["lines"][:_MAX_ROWS])]
        source = "lines"
    elif isinstance(payload.get("text"), str):
        lines = payload["text"].splitlines()
        if len(lines) > _MAX_ROWS:
            raise NonRetryableError("transform_too_many_rows:%d" % _MAX_ROWS)
        rows = [{"line": ln, "index": i} for i, ln in enumerate(lines)]
        source = "text"
    else:
        raise NonRetryableError("transform_input_required")
    if len(rows) > _MAX_ROWS:
        raise NonRetryableError("transform_too_many_rows:%d>%d" % (len(rows), _MAX_ROWS))
    return rows, source


def _agg_compute(spec: Any, rows: list, row_vals: list) -> Any:
    if isinstance(spec, str):
        spec = {"fn": spec}
    if not isinstance(spec, dict):
        raise NonRetryableError("transform_bad_agg")
    fn = str(spec.get("fn") or "count").lower()
    field = spec.get("field")
    if field is None:
        vals = row_vals
    else:
        vals = []
        for r in rows:
            ex, v = _row_get(r, field)
            vals.append(v if ex else None)
    nonnull = [v for v in vals if v is not None]
    if fn == "count":
        return len(vals) if field is None else len(nonnull)
    if fn in ("count_distinct", "distinct", "nunique"):
        keys = []
        seen = set()
        for v in nonnull:
            k = v if isinstance(v, (str, int, float, bool)) else json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
            if k not in seen:
                seen.add(k)
                keys.append(v)
        if spec.get("list"):
            return [_trim_json(x, 300, 0) for x in keys[:200]]
        return len(keys)
    if fn in ("sum", "avg", "mean", "min", "max", "median"):
        nums = [x for x in (_to_float(v) for v in nonnull) if x is not None]
        if not nums:
            return None
        if fn == "sum":
            s = sum(nums)
            return int(s) if all(float(x).is_integer() for x in nums) and s == int(s) else round(s, 6)
        if fn in ("avg", "mean"):
            return round(sum(nums) / len(nums), 6)
        if fn == "min":
            return min(nums)
        if fn == "max":
            return max(nums)
        sn = sorted(nums)
        m = len(sn)
        return sn[m // 2] if m % 2 else round((sn[m // 2 - 1] + sn[m // 2]) / 2, 6)
    if fn in ("first", "last"):
        seq = nonnull if field is not None else vals
        if not seq:
            return None
        return _trim_json(seq[0] if fn == "first" else seq[-1], 500, 0)
    if fn == "join":
        sep = str(spec.get("sep", ","))[:10]
        return sep.join(str(v) for v in nonnull[:1000])[:5000]
    if fn == "min_str":
        return min((str(v) for v in nonnull), default=None)
    if fn == "max_str":
        return max((str(v) for v in nonnull), default=None)
    raise NonRetryableError("transform_unknown_agg:%s" % fn[:30])


def _normalize_rule(val: str, rules: list) -> str:
    out = val
    for rule in rules:
        if rule == "trim":
            out = out.strip()
        elif rule == "lstrip":
            out = out.lstrip()
        elif rule == "rstrip":
            out = out.rstrip()
        elif rule == "lower":
            out = out.lower()
        elif rule == "upper":
            out = out.upper()
        elif rule == "title":
            out = out.title()
        elif rule == "collapse_ws":
            out = re.sub(r"\s+", " ", out)
        elif rule == "digits_only":
            out = re.sub(r"\D+", "", out)
        elif rule == "remove_accents":
            out = "".join(c for c in unicodedata.normalize("NFKD", out) if not unicodedata.combining(c))
        elif rule == "strip_tags":
            out = re.sub(r"<[^>]{0,500}>", " ", out)
        else:
            raise NonRetryableError("transform_unknown_rule:%s" % str(rule)[:30])
    return out


def _url_normalize_one(u: str, strip_utm: bool = True) -> Optional[str]:
    try:
        p = urllib.parse.urlsplit(u.strip())
    except ValueError:
        return None
    scheme = (p.scheme or "").lower()
    if not scheme or not p.hostname:
        return None
    host = p.hostname.lower().rstrip(".")
    port = p.port
    netloc = host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = "%s:%d" % (host, port)
    if p.username:
        netloc = p.username + ("@" + netloc)
    path = p.path or "/"
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    if strip_utm:
        pairs = [(k, v) for k, v in pairs if not (k.lower().startswith("utm_") or k.lower() in ("fbclid", "gclid", "yclid"))]
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    query = urllib.parse.urlencode(pairs)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def _transform_apply(name: str, rows: list, op: dict) -> list:
    if name == "filter":
        cond = op.get("where")
        if cond is None:
            cond = op.get("cond")
        if cond is None and "expr" in op:
            cond = {"expr": op["expr"]}
        if cond is None:
            raise NonRetryableError("transform_filter_needs_where_or_expr")
        return [r for r in rows if _cond_match(r, cond)]
    if name in ("map", "compute", "add_fields"):
        set_exprs: dict[str, Any] = {}
        for k, v in list((op.get("set") or op.get("fields") or {}).items())[:50]:
            set_exprs[str(k)] = v
        for k, v in list((op.get("exprs") or {}).items())[:50]:
            set_exprs[str(k)] = {"expr": v}
        literals = op.get("literals") or {}
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for k, v in literals.items():
                d[str(k)] = v
            for k, v in set_exprs.items():
                if isinstance(v, str) and v.startswith("="):
                    d[k] = _safe_eval_expr(v[1:], d)
                elif isinstance(v, dict) and "expr" in v:
                    d[k] = _safe_eval_expr(str(v["expr"]), d)
                elif isinstance(v, dict) and "literal" in v:
                    d[k] = v["literal"]
                else:
                    d[k] = v
            out_rows.append(d)
        return out_rows
    if name == "rename":
        mapping = op.get("map") or {}
        if not isinstance(mapping, dict):
            raise NonRetryableError("transform_bad_rename_map")
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for old, new in mapping.items():
                if old in d:
                    d[str(new)] = d.pop(old)
            out_rows.append(d)
        return out_rows
    if name == "drop":
        fields = op.get("fields") or ([op["field"]] if op.get("field") else [])
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for f in fields:
                d.pop(f, None)
            out_rows.append(d)
        return out_rows
    if name in ("select", "keep"):
        fields = op.get("fields") or []
        if not isinstance(fields, list) or not fields:
            raise NonRetryableError("transform_select_needs_fields")
        return [{f: _row_ensure_dict(r).get(f) for f in fields[:50]} for r in rows]
    if name == "template":
        out_name = str(op.get("out") or "text")
        fmt = op.get("format")
        if not isinstance(fmt, str) or len(fmt) > 500:
            raise NonRetryableError("transform_template_bad_format")
        def _fmt(r: Any) -> str:
            def repl(m: re.Match) -> str:
                ex, v = _row_get(r, m.group(1))
                return "" if not ex or v is None else str(v)
            return re.sub(r"\{([A-Za-z_][\w.]*)\}", repl, fmt)[:2000]
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            d[out_name] = _fmt(r)
            out_rows.append(d)
        return out_rows
    if name == "sort":
        by = op.get("by") or op.get("field")
        desc = str(op.get("order") or "asc").lower() in ("desc", "descending")
        def _key(r: Any):
            ex, v = _row_get(r, by) if by else (True, r)
            if not ex or v is None:
                return (1, 0, 0)
            if isinstance(v, bool):
                return (0, 0, int(v))
            if isinstance(v, (int, float)):
                return (0, 0, v)
            n = _to_float(v)
            if n is not None:
                return (0, 0, n)
            return (0, 1, str(v).lower())
        out_rows = sorted(rows, key=_key, reverse=desc)
        lim = op.get("limit")
        if lim is not None:
            out_rows = out_rows[:_clamp_int(lim, 0, _MAX_ROWS, len(out_rows))]
        return out_rows
    if name == "group":
        by = op.get("by") if op.get("by") is not None else op.get("field")
        aggs = op.get("agg") or {}
        if not isinstance(aggs, dict):
            raise NonRetryableError("transform_group_bad_agg")
        buckets: dict[str, dict] = {}
        order: list[str] = []
        for r in rows:
            if by is None:
                key_vals: tuple = ()
            elif isinstance(by, list):
                key_vals = tuple(_row_get(r, b)[1] for b in by)
            else:
                key_vals = (_row_get(r, by)[1],)
            gk = json.dumps(list(key_vals), ensure_ascii=False, sort_keys=True, default=str)
            if gk not in buckets:
                buckets[gk] = {"keys": key_vals, "rows": []}
                order.append(gk)
            buckets[gk]["rows"].append(r)
        out_rows = []
        by_name = str(op.get("as") or "group")
        for gk in order:
            b = buckets[gk]
            grow: dict[str, Any] = {}
            if by is None:
                grow[by_name] = None
            elif isinstance(by, list):
                grow[by_name] = {str(b): v for b, v in zip(by, b["keys"])}
            else:
                grow[by_name] = b["keys"][0]
            grow["count"] = len(b["rows"])
            for aname, aspec in list(aggs.items())[:50]:
                grow[str(aname)] = _agg_compute(aspec, b["rows"], b["rows"])
            out_rows.append(grow)
        sort_by = op.get("sort_by")
        if sort_by:
            sb = str(sort_by)
            out_rows.sort(key=lambda x: (x.get(sb) is None, x.get(sb)), reverse=bool(op.get("desc")))
        else:
            out_rows.sort(key=lambda x: x.get("count", 0), reverse=True)
        lim = op.get("limit")
        if lim is not None:
            out_rows = out_rows[:max(1, _clamp_int(lim, 1, 2000, 200))]
        return out_rows
    if name == "aggregate":
        aggs = op.get("agg") or {}
        if not isinstance(aggs, dict):
            raise NonRetryableError("transform_aggregate_bad_agg")
        grow = {}
        for aname, aspec in list(aggs.items())[:50]:
            grow[str(aname)] = _agg_compute(aspec, rows, rows)
        if op.get("with_count", True):
            grow.setdefault("count", len(rows))
        return [grow]
    if name == "dedup":
        by = op.get("by") if op.get("by") is not None else (op.get("field") if op.get("field") is not None else op.get("keys"))
        seen = set()
        out_rows = []
        for r in rows:
            if by is None:
                key = compact_json(r)
            elif isinstance(by, list):
                key = compact_json([_row_get(r, b)[1] for b in by])
            else:
                key = compact_json(_row_get(r, by)[1])
            if key in seen:
                continue
            seen.add(key)
            out_rows.append(r)
        return out_rows
    if name == "normalize":
        fields = op.get("fields")
        rules = op.get("rules") or ["trim", "collapse_ws"]
        if not isinstance(rules, list):
            raise NonRetryableError("transform_bad_rules")
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            keys = fields if isinstance(fields, list) else [k for k, v in d.items() if isinstance(v, str)]
            for f in keys:
                if f in d and isinstance(d[f], str):
                    d[f] = _normalize_rule(d[f], rules)
            out_rows.append(d)
        return out_rows
    if name == "regex_extract":
        fields_spec = op.get("fields")
        if fields_spec is None and op.get("pattern") is not None:
            fields_spec = {str(op.get("out") or "match"): {"from": op.get("from") or op.get("field") or "text",
                                                            "pattern": op.get("pattern"),
                                                            "group": op.get("group"), "all": op.get("all")}}
        if not isinstance(fields_spec, dict):
            raise NonRetryableError("transform_regex_extract_bad_fields")
        compiled = []
        for out_name, spec in list(fields_spec.items())[:50]:
            if isinstance(spec, str):
                spec = {"pattern": spec}
            if not isinstance(spec, dict):
                raise NonRetryableError("transform_regex_extract_bad_spec")
            pat = spec.get("pattern")
            if not isinstance(pat, str) or not pat or len(pat) > 300:
                raise NonRetryableError("transform_bad_regex_pattern")
            try:
                rx = re.compile(pat, _regex_flags(spec.get("flags")))
            except re.error as e:
                raise NonRetryableError("transform_bad_regex:%s" % str(e)[:80]) from e
            compiled.append((str(out_name), spec.get("from") or spec.get("field") or "text",
                             rx, _clamp_int(spec.get("group"), 0, 20, 1 if rx.groups else 0),
                             bool(spec.get("all"))))
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for out_name, src_field, rx, grp, allf in compiled:
                ex, src = _row_get(r, src_field)
                s = "" if not ex or src is None else str(src)[:_MAX_TEXT_FIELD]
                if allf:
                    found = []
                    for m in rx.finditer(s):
                        try:
                            val = m.group(grp)
                        except IndexError:
                            val = m.group(0)
                        found.append(val[:500] if isinstance(val, str) else val)
                        if len(found) >= 100:
                            break
                    d[out_name] = found
                else:
                    m = rx.search(s)
                    val = None
                    if m:
                        try:
                            val = m.group(grp)
                        except IndexError:
                            val = m.group(0)
                    d[out_name] = val[:500] if isinstance(val, str) else val
            out_rows.append(d)
        return out_rows
    if name == "word_count":
        field = op.get("field") or op.get("from")
        texts = []
        if field is not None:
            for r in rows:
                ex, v = _row_get(r, field)
                if ex and v is not None:
                    texts.append(str(v))
        else:
            texts = [str(r) if not isinstance(r, dict) else " ".join(str(v) for v in r.values() if v is not None) for r in rows]
        blob = " ".join(texts).lower()[:2000000]
        words = re.findall(r"\w+", blob, flags=re.UNICODE)
        min_len = _clamp_int(op.get("min_length"), 1, 50, 1)
        stop = {str(s).lower() for s in (op.get("stopwords") or [])}
        counts: dict[str, int] = {}
        for w in words:
            if len(w) < min_len or w in stop:
                continue
            counts[w] = counts.get(w, 0) + 1
        top = _clamp_int(op.get("top"), 1, 200, 20)
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
        if op.get("keep_rows"):
            return rows
        return [{"word": w, "count": c} for w, c in ranked]
    if name == "hash":
        algo = str(op.get("algo") or "sha256").lower()
        if algo not in ("sha256", "sha1", "md5", "sha512"):
            raise NonRetryableError("transform_bad_hash_algo:%s" % algo[:20])
        fields = op.get("fields") or ([op["field"]] if op.get("field") else [])
        if not isinstance(fields, list) or not fields:
            raise NonRetryableError("transform_hash_needs_fields")
        prefix = str(op.get("prefix") or "")
        trunc = op.get("truncate")
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for f in fields[:50]:
                v = d.get(f)
                if v is None:
                    d["%s_%s" % (f, algo)] = None
                    continue
                h = hashlib.new(algo, str(v).encode("utf-8")).hexdigest()
                if trunc is not None:
                    t = _clamp_int(trunc, 4, 128, len(h))
                    h = h[:t]
                out_name = str(op.get("out")) if (op.get("out") and len(fields) == 1) else "%s_%s" % (f, algo)
                d[out_name] = prefix + h
            out_rows.append(d)
        return out_rows
    if name == "url_normalize":
        field = op.get("field") or op.get("from")
        if not field:
            raise NonRetryableError("transform_url_normalize_needs_field")
        out_name = str(op.get("out") or ("%s_norm" % field))
        strip_utm = bool(op.get("strip_utm", True))
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            v = d.get(field)
            d[out_name] = _url_normalize_one(str(v), strip_utm) if v is not None else None
            out_rows.append(d)
        return out_rows
    if name == "score":
        out_name = str(op.get("out") or "score")
        base = _to_float(op.get("base")) or 0.0
        rules = op.get("rules") or []
        if not isinstance(rules, list) or len(rules) > 50:
            raise NonRetryableError("transform_score_bad_rules")
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            total = base
            for rule in rules:
                if not isinstance(rule, dict):
                    raise NonRetryableError("transform_bad_score_rule")
                if "when" in rule:
                    if _cond_match(r, rule["when"]):
                        add = _to_float(rule.get("add", rule.get("weight", 0)))
                        total += add or 0.0
                elif "field" in rule:
                    ex, v = _row_get(r, rule["field"])
                    n = _to_float(v) if ex else None
                    if n is None:
                        n = _to_float(rule.get("default")) or 0.0
                    total += n * (_to_float(rule.get("weight")) or 0.0)
            if op.get("min") is not None:
                total = max(total, _to_float(op["min"]) or 0.0)
            if op.get("max") is not None:
                total = min(total, _to_float(op["max"]) or 0.0)
            if op.get("round") is not None:
                total = round(total, _clamp_int(op["round"], 0, 6, 2))
            if total == int(total):
                total = int(total)
            d[out_name] = total
            out_rows.append(d)
        return out_rows
    if name == "cast":
        fields_spec = op.get("fields") or {}
        if not isinstance(fields_spec, dict):
            raise NonRetryableError("transform_cast_bad_fields")
        out_rows = []
        for r in rows:
            d = _row_ensure_dict(r)
            for f, typ in list(fields_spec.items())[:50]:
                v = d.get(f)
                t = str(typ).lower()
                if v is None:
                    d[f] = None
                elif t == "int":
                    n = _to_float(v)
                    d[f] = int(n) if n is not None else None
                elif t == "float":
                    d[f] = _to_float(v)
                elif t == "str":
                    d[f] = str(v)
                elif t == "bool":
                    if isinstance(v, str):
                        d[f] = v.strip().lower() in ("true", "1", "yes", "y", "on")
                    else:
                        d[f] = bool(v)
                else:
                    raise NonRetryableError("transform_bad_cast:%s" % t[:20])
            out_rows.append(d)
        return out_rows
    if name == "limit":
        off = _clamp_int(op.get("offset"), 0, _MAX_ROWS, 0)
        n = _clamp_int(op.get("n", op.get("limit")), 0, _MAX_ROWS, 100)
        return rows[off:off + n]
    raise NonRetryableError("transform_unknown_op:%s" % name[:30])


def _handle_transform(payload: dict, ctx: JobContext) -> dict:
    _maybe_delay(payload, ctx)
    t0 = time.time()
    rows, source = _transform_input(payload)
    ops = payload.get("ops")
    if ops is None and payload.get("op") is not None:
        ops = [payload]
    if not isinstance(ops, list) or not ops:
        raise NonRetryableError("transform_ops_required")
    if len(ops) > 50:
        raise NonRetryableError("transform_too_many_ops:%d>50" % len(ops))
    count_in = len(rows)
    applied = []
    for i, op in enumerate(ops):
        if not isinstance(op, dict):
            raise NonRetryableError("transform_bad_op:%d" % i)
        name = str(op.get("op") or "").strip().lower()
        rows = _transform_apply(name, rows, op)
        applied.append(name)
    max_rows = _clamp_int(payload.get("max_rows"), 1, 2000, 100)
    return {
        "ok": True, "kind": "transform", "worker_id": ctx.worker_id, "node": ctx.node,
        "source": source, "count_in": count_in, "count_out": len(rows),
        "ops_applied": applied, "rows": rows[:max_rows],
        "rows_truncated": len(rows) > max_rows,
        "elapsed_ms": round((time.time() - t0) * 1000, 2),
    }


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
    if k in ("extract", "html_extract"):
        return _handle_extract(payload, ctx)
    if k in ("transform", "batch_compute"):
        return _handle_transform(payload, ctx)
    if k in ("verify", "multi_probe"):
        return _handle_verify(payload, ctx)
    if k == "rss_sitemap":
        return _handle_rss_sitemap(payload, ctx)
    if k == "safe_eval_expr":
        return _handle_safe_eval_expr(payload, ctx)
    if k == "sysinfo":
        return _handle_sysinfo(payload, ctx)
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
