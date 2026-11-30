"""The ONLY place this tool speaks HTTP.

Passivity is enforced here, structurally, rather than by convention:

* only GET, HEAD and OPTIONS exist (``ALLOWED_METHODS``); there is no code path
  that can send a request body, so no form posts, payloads or logins;
* the first request of any fetch must target the site root or one of four
  standard public files (``ALLOWED_PATHS``), with no query string;
* redirects are followed manually, GET only, same hostname only, max 5 hops;
* a hard request budget and a polite delay between requests;
* every request is logged and ends up in the report, so a client can audit it.

``tests/test_passivity.py`` checks (via the AST) that no other module imports a
networking library, so this file is the single choke point.
"""

from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from . import __version__

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ALLOWED_PATHS = frozenset({"/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"})
MAX_REQUESTS = 30
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 256 * 1024
USER_AGENT = f"passive-web-audit/{__version__} (+passive read-only assessment)"


class PassivityViolation(RuntimeError):
    """Raised when code tries to do anything outside the passive allow-list."""


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class Response:
    url: str
    method: str
    status: int
    reason: str
    headers: List[Tuple[str, str]]
    body: bytes = b""
    verified_tls: Optional[bool] = None   # None for plain http
    redirects: List[str] = field(default_factory=list)

    def header(self, name: str) -> Optional[str]:
        values = self.header_all(name)
        return values[0] if values else None

    def header_all(self, name: str) -> List[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class RequestLogEntry:
    method: str
    url: str
    status: Optional[int]
    note: str = ""


class PassiveClient:
    def __init__(self, timeout: float = 10.0, delay: float = 0.5, max_requests: int = MAX_REQUESTS):
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.log: List[RequestLogEntry] = []
        self._last = 0.0

    # -- public API -------------------------------------------------------
    def fetch(self, url: str, method: str = "GET", *, verify: bool = True,
              follow_redirects: bool = False) -> Response:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise PassivityViolation(f"method {method} is not allowed")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise PassivityViolation("only http and https are allowed")
        if parts.query or parts.fragment or parts.path not in ALLOWED_PATHS:
            raise PassivityViolation(f"path {parts.path or '/'!r} is not on the passive allow-list")
        host = parts.hostname
        hops: List[str] = []
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            resp = self._one_request(current, method, verify)
            resp.redirects = list(hops)
            location = resp.header("Location")
            if not (follow_redirects and resp.status in (301, 302, 303, 307, 308) and location):
                return resp
            nxt = urljoin(current, location)
            np = urlsplit(nxt)
            if np.scheme not in ("http", "https") or (np.hostname or "").lower() != (host or "").lower():
                return resp  # never leave the host we were asked to assess
            hops.append(nxt)
            current, method = nxt, "GET" if method != "HEAD" else "HEAD"
        return resp

    # -- internals --------------------------------------------------------
    def _one_request(self, url: str, method: str, verify: bool) -> Response:
        if len(self.log) >= self.max_requests:
            raise BudgetExceeded(f"request budget of {self.max_requests} exhausted")
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        parts = urlsplit(url)
        host = parts.hostname
        if not host:
            raise ValueError(f"URL has no host: {url!r}")
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        https = parts.scheme == "https"
        entry = RequestLogEntry(method, url, None)
        self.log.append(entry)
        try:
            if https:
                ctx = ssl.create_default_context()
                if not verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host, parts.port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, parts.port, timeout=self.timeout)
            try:
                conn.request(method, path, headers={
                    "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
                r = conn.getresponse()
                body = b"" if method != "GET" else r.read(MAX_BODY_BYTES)
                entry.status = r.status
                if https and not verify:
                    entry.note = "certificate verification disabled to read headers"
                return Response(url, method, r.status, r.reason, r.getheaders(), body,
                                verified_tls=(verify if https else None))
            finally:
                conn.close()
        except Exception as exc:
            entry.note = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self._last = time.monotonic()
