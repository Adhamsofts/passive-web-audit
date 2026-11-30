"""Orchestrates the checks. All network access goes through PassiveClient / tls."""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from . import checks
from .client import PassiveClient, RequestLogEntry
from .findings import RANK, Finding
from .target import Target, origin
from .tls import TlsInfo, inspect_tls


@dataclass
class ScanResult:
    target: Target
    started: datetime
    finished: datetime
    findings: List[Finding]
    requests: List[RequestLogEntry]
    tls: Optional[TlsInfo]
    notes: List[str] = field(default_factory=list)

    def counts(self) -> dict:
        c = {s: 0 for s in RANK}
        for f in self.findings:
            c[f.severity] += 1
        return c


def _try(client: PassiveClient, url: str, method: str = "GET", **kw):
    """Fetch; on certificate failure retry once without verification (still a plain GET)."""
    try:
        return client.fetch(url, method, **kw), None
    except ssl.SSLCertVerificationError as exc:
        if not url.startswith("https"):
            return None, str(exc)
        try:
            return client.fetch(url, method, verify=False, **kw), None
        except (OSError, ssl.SSLError, ValueError) as exc2:
            return None, f"{type(exc2).__name__}: {exc2}"
    except (OSError, ssl.SSLError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def scan(target: Target, client: Optional[PassiveClient] = None, timeout: float = 10.0) -> ScanResult:
    client = client or PassiveClient(timeout=timeout)
    started = datetime.now(timezone.utc)
    findings: List[Finding] = []
    notes: List[str] = []
    host = target.host

    https_base = origin("https", host, target.https_port) if target.https_port else None
    http_base = origin("http", host, target.http_port) if target.http_port else None

    https_resp = https_err = http_resp = http_err = None
    if https_base:
        https_resp, https_err = _try(client, https_base + "/", follow_redirects=True)
    if http_base:
        http_resp, http_err = _try(client, http_base + "/")   # no follow: we want the raw redirect
    if https_base and http_base:
        findings += checks.check_https_and_redirect(https_resp, https_err, http_resp, http_err, host)
    elif https_base:
        findings += checks.check_https_and_redirect(https_resp, https_err, None, "not probed (custom port)", host)
    else:
        findings += checks.check_https_and_redirect(None, "not probed (custom http port)", http_resp, http_err, host)
        findings = [f for f in findings if f.id != "HTTPS-AVAIL"]
        notes.append("HTTPS was not probed because a custom http:// port was given.")

    main = https_resp or http_resp
    main_is_https = https_resp is not None
    main_base = https_base if main_is_https else http_base
    tls_info = None
    if target.https_port is not None:
        tls_info = inspect_tls(host, target.https_port, timeout=client.timeout)
        findings += checks.check_tls(tls_info, target.is_ip)

    if main is not None and main_base is not None:
        base = main_base
        findings += checks.check_security_headers(main, main_is_https)
        findings += checks.check_disclosure(main)
        findings += checks.check_cookies(main, main_is_https)
        opt, opt_err = _try(client, base + "/", "OPTIONS")
        findings += checks.check_methods(opt, opt_err)
        robots, _ = _try(client, base + "/robots.txt")
        findings += checks.check_robots(robots)
        sitemap, _ = _try(client, base + "/sitemap.xml")
        findings += checks.check_sitemap(sitemap)
        sec, _ = _try(client, base + "/.well-known/security.txt")
        findings += checks.check_security_txt(sec)
    else:
        notes.append("The site could not be reached over HTTP or HTTPS; page-level checks were skipped.")
        findings.append(Finding("REACH", "Target not reachable", "info", "Reachability",
                                f"HTTPS: {https_err}; HTTP: {http_err}"))
    if target.is_ip:
        notes.append("Target is an IP address: certificate hostname checks and virtual-host content may differ from the real domain. Prefer scanning the hostname.")

    findings.sort(key=lambda f: (RANK[f.severity], f.category, f.id))
    return ScanResult(target, started, datetime.now(timezone.utc), findings, list(client.log), tls_info, notes)
