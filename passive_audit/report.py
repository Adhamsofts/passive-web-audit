"""Render a ScanResult as console text, JSON, or Markdown."""

from __future__ import annotations

import json
from typing import List

from . import __version__
from .findings import RANK, SEVERITIES
from .scanner import ScanResult

TESTED = [
    "Security response headers on the landing page (HSTS, CSP, framing, nosniff, Referrer-Policy, Permissions-Policy, CORS)",
    "HTTPS availability and HTTP to HTTPS redirect behaviour",
    "TLS protocol version, cipher, certificate validity, hostname match and expiry (ordinary handshakes only)",
    "Whether deprecated TLS 1.0/1.1 handshakes are accepted (handshake only, no data sent)",
    "Cookie flags on the landing page response (Secure, HttpOnly, SameSite)",
    "Information disclosure in response headers and banners",
    "robots.txt, sitemap.xml and /.well-known/security.txt (read, not crawled)",
    "HTTP methods the server advertises via OPTIONS (advertised methods are never invoked)",
]
NOT_TESTED = [
    "Application logic, authentication, authorisation and session handling",
    "Injection flaws (SQL, XSS, command, etc.): no payloads are ever sent",
    "Forms, APIs behind login, or any state-changing request (POST/PUT/DELETE are impossible in this tool)",
    "Directory or file discovery, brute forcing, fuzzing, port scanning",
    "Software vulnerabilities in specific versions (versions are reported, not exploited or probed)",
    "Anything beyond the site root and four standard public files",
]


def _sorted(res: ScanResult):
    return sorted(res.findings, key=lambda f: (RANK[f.severity], f.category, f.id))


def to_dict(res: ScanResult) -> dict:
    return {
        "tool": "passive-web-audit", "version": __version__,
        "target": {"input": res.target.raw, "host": res.target.host, "is_ip": res.target.is_ip},
        "started": res.started.isoformat(), "finished": res.finished.isoformat(),
        "summary": res.counts(),
        "findings": [f.to_dict() for f in _sorted(res)],
        "requests": [{"method": r.method, "url": r.url, "status": r.status, "note": r.note} for r in res.requests],
        "notes": res.notes, "tested": TESTED, "not_tested": NOT_TESTED,
    }


def to_json(res: ScanResult) -> str:
    return json.dumps(to_dict(res), indent=2)


def _summary_line(res: ScanResult) -> str:
    c = res.counts()
    return "  ".join(f"{s}: {c[s]}" for s in SEVERITIES)


def to_console(res: ScanResult) -> str:
    L: List[str] = []
    L.append(f"passive-web-audit {__version__}  |  target: {res.target.host}")
    L.append("=" * 72)
    L.append(_summary_line(res))
    L.append("")
    for f in _sorted(res):
        if f.severity == "pass":
            continue
        L.append(f"[{f.severity.upper():8}] {f.title}  ({f.id})")
        L.append(f"           evidence: {f.evidence}")
        if f.remediation:
            L.append(f"           fix:      {f.remediation}")
    passed = [f for f in _sorted(res) if f.severity == "pass"]
    if passed:
        L.append("")
        L.append("Passed checks:")
        L += [f"  ok  {f.title}" for f in passed]
    for n in res.notes:
        L.append(f"note: {n}")
    L.append("")
    L.append(f"{len(res.requests)} requests made, all GET/HEAD/OPTIONS on public paths.")
    return "\n".join(L)


def to_markdown(res: ScanResult) -> str:
    c = res.counts()
    L: List[str] = [f"# Passive web security assessment: {res.target.host}", ""]
    L.append(f"- **Target:** `{res.target.host}`" + (" (IP address)" if res.target.is_ip else ""))
    L.append(f"- **Run:** {res.started:%Y-%m-%d %H:%M} UTC, tool passive-web-audit {__version__}")
    L.append("- **Mode:** strictly passive (no attacks, payloads or authentication attempts)")
    L.append("")
    L.append("## Summary")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES:
        label = "pass (no issue)" if s == "pass" else s
        L.append(f"| {label} | {c[s]} |")
    L.append("")
    L.append("## Findings")
    issues = [f for f in _sorted(res) if f.severity != "pass"]
    if not issues:
        L += ["", "No issues found by the checks in scope."]
    for f in issues:
        L += ["", f"### [{f.severity.upper()}] {f.title}", "",
              f"- **ID:** {f.id}", f"- **Category:** {f.category}",
              f"- **Evidence:** {f.evidence}"]
        if f.remediation:
            L.append(f"- **How to fix:** {f.remediation}")
    passed = [f for f in _sorted(res) if f.severity == "pass"]
    if passed:
        L += ["", "## Checks passed", ""]
        L += [f"- {f.title}: {f.evidence}" for f in passed]
    L += ["", "## Methodology", "",
          "This assessment is **passive**. The tool reads what any visitor's browser can read, and nothing else. "
          "It sends only `GET`, `HEAD` and `OPTIONS` requests to the site root and four standard public files "
          "(`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`), and performs TLS handshakes. "
          "It cannot send request bodies, so it cannot submit forms, log in, or deliver payloads. "
          "Request volume is capped and rate limited.", "", "**What was tested**", ""]
    L += [f"- {t}" for t in TESTED]
    L += ["", "**What was not tested**", ""] + [f"- {t}" for t in NOT_TESTED]
    L += ["", "A clean report means the checked configuration looked sound. It is not a guarantee that the site has no vulnerabilities. "
          "A full penetration test needs written authorisation and active testing."]
    if res.notes:
        L += ["", "**Notes**", ""] + [f"- {n}" for n in res.notes]
    L += ["", "### Requests made", "", "| # | Method | URL | Status | Note |", "|---|---|---|---|---|"]
    for i, r in enumerate(res.requests, 1):
        L.append(f"| {i} | {r.method} | {r.url} | {r.status if r.status is not None else 'error'} | {r.note} |")
    L.append("")
    return "\n".join(L)
