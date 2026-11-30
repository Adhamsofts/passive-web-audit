"""Pure analysis functions: they look at responses already fetched and return findings.

Nothing in this module touches the network.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlsplit

from .client import Response
from .findings import Finding
from .tls import TlsInfo

H = "Security headers"


def check_security_headers(resp: Response, https: bool) -> List[Finding]:
    out: List[Finding] = []

    def f(*a, **k):
        out.append(Finding(*a, **k))

    hsts = resp.header("Strict-Transport-Security")
    if https:
        if not hsts:
            f("HDR-HSTS", "HSTS header missing", "medium", H, "No Strict-Transport-Security header.",
              "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.")
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                f("HDR-HSTS", "HSTS max-age is short", "low", H, f"Strict-Transport-Security: {hsts}",
                  "Raise max-age to at least 15552000 (6 months); 31536000 is the usual target.")
            else:
                f("HDR-HSTS", "HSTS enabled", "pass", H, f"Strict-Transport-Security: {hsts}")

    csp = resp.header("Content-Security-Policy")
    if not csp:
        f("HDR-CSP", "Content-Security-Policy missing", "medium", H, "No Content-Security-Policy header.",
          "Define a CSP that limits script and frame sources, e.g. `default-src 'self'`, then tighten per page.")
    else:
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
        if re.search(r"(script-src|default-src)[^;]*\s\*(\s|;|$)", csp):
            weak.append("wildcard source")
        if weak:
            f("HDR-CSP", "Content-Security-Policy is weak", "low", H,
              f"Policy allows: {', '.join(weak)}. Header: {csp[:200]}",
              "Remove unsafe-inline/unsafe-eval and wildcards; use nonces or hashes for scripts.")
        else:
            f("HDR-CSP", "Content-Security-Policy present", "pass", H, f"Content-Security-Policy: {csp[:200]}")

    xfo = resp.header("X-Frame-Options")
    framing = (csp and "frame-ancestors" in csp.lower()) or (xfo and xfo.strip().lower() in ("deny", "sameorigin"))
    if framing:
        f("HDR-FRAME", "Clickjacking protection present", "pass", H, f"X-Frame-Options: {xfo}" if xfo else "CSP frame-ancestors set")
    else:
        f("HDR-FRAME", "Clickjacking protection missing", "medium", H,
          "Neither X-Frame-Options nor CSP frame-ancestors is set.",
          "Send `X-Frame-Options: DENY` (or SAMEORIGIN) or `Content-Security-Policy: frame-ancestors 'none'`.")

    xcto = resp.header("X-Content-Type-Options")
    if xcto and xcto.strip().lower() == "nosniff":
        f("HDR-XCTO", "X-Content-Type-Options: nosniff set", "pass", H, f"X-Content-Type-Options: {xcto}")
    else:
        f("HDR-XCTO", "X-Content-Type-Options missing", "low", H, "Header absent or not `nosniff`.",
          "Send `X-Content-Type-Options: nosniff`.")

    if resp.header("Referrer-Policy"):
        f("HDR-REF", "Referrer-Policy present", "pass", H, f"Referrer-Policy: {resp.header('Referrer-Policy')}")
    else:
        f("HDR-REF", "Referrer-Policy missing", "low", H, "No Referrer-Policy header.",
          "Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).")

    if resp.header("Permissions-Policy") or resp.header("Feature-Policy"):
        f("HDR-PERM", "Permissions-Policy present", "pass", H, "Header present.")
    else:
        f("HDR-PERM", "Permissions-Policy missing", "info", H, "No Permissions-Policy header.",
          "Restrict powerful browser features, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.")

    acao, acac = resp.header("Access-Control-Allow-Origin"), resp.header("Access-Control-Allow-Credentials")
    if acao == "*" and (acac or "").lower() == "true":
        f("HDR-CORS", "CORS allows any origin with credentials", "high", H,
          "Access-Control-Allow-Origin: * together with Allow-Credentials: true.",
          "Never combine a wildcard origin with credentials; allow-list specific origins.")
    elif acao == "*":
        f("HDR-CORS", "CORS allows any origin", "info", H, "Access-Control-Allow-Origin: *",
          "Fine for public static content; otherwise restrict to known origins.")
    return out


_VERSIONED = re.compile(r"\d+\.\d+")


def check_disclosure(resp: Response) -> List[Finding]:
    out: List[Finding] = []
    server = resp.header("Server")
    if server:
        if _VERSIONED.search(server):
            out.append(Finding("INFO-SERVER", "Server banner reveals software version", "low", "Information disclosure",
                               f"Server: {server}", "Hide the version (e.g. `server_tokens off` in nginx, `ServerTokens Prod` in Apache)."))
        else:
            out.append(Finding("INFO-SERVER", "Server banner reveals software name", "info", "Information disclosure",
                               f"Server: {server}", "Optional: remove or genericise the Server header."))
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache",
                 "X-Runtime", "X-Backend-Server", "X-Served-By"):
        v = resp.header(name)
        if v:
            sev = "low" if _VERSIONED.search(v) or name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version") else "info"
            out.append(Finding(f"INFO-{name.upper()}", f"{name} header discloses technology", sev, "Information disclosure",
                               f"{name}: {v}", f"Remove the {name} header at the application or proxy layer."))
    if not out:
        out.append(Finding("INFO-BANNER", "No technology banners found", "pass", "Information disclosure",
                           "No Server/X-Powered-By style headers with detail."))
    return out


_SESSIONY = re.compile(r"sess|sid|auth|token|jwt|login", re.I)


def check_cookies(resp: Response, https: bool) -> List[Finding]:
    raw = resp.header_all("Set-Cookie")
    if not raw:
        return [Finding("COOKIE-NONE", "No cookies set on the landing page", "info", "Cookies",
                        "No Set-Cookie header on the root response.")]
    out: List[Finding] = []
    for line in raw:
        parts = [p.strip() for p in line.split(";")]
        name = parts[0].split("=", 1)[0]
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
        sensitive = bool(_SESSIONY.search(name))
        problems = []
        if https and "secure" not in attrs:
            problems.append(("Secure", "medium" if sensitive else "low"))
        if "httponly" not in attrs:
            problems.append(("HttpOnly", "medium" if sensitive else "low"))
        if "samesite" not in attrs:
            problems.append(("SameSite", "low"))
        elif attrs["samesite"].lower() == "none" and "secure" not in attrs:
            problems.append(("Secure (required with SameSite=None)", "medium"))
        if not problems:
            out.append(Finding(f"COOKIE-{name}", f"Cookie '{name}' has recommended flags", "pass", "Cookies", f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:])}"))
            continue
        worst = "medium" if any(s == "medium" for _, s in problems) else "low"
        out.append(Finding(f"COOKIE-{name}", f"Cookie '{name}' missing flags: {', '.join(p for p, _ in problems)}", worst, "Cookies",
                           f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:])}",
                           "Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on the cookie; HttpOnly is essential for session cookies."))
    return out


def check_https_and_redirect(https_resp: Optional[Response], https_error: Optional[str],
                             http_resp: Optional[Response], http_error: Optional[str], host: str) -> List[Finding]:
    out: List[Finding] = []
    C = "HTTPS and redirects"
    if https_resp is None:
        out.append(Finding("HTTPS-AVAIL", "HTTPS not available", "high", C,
                           f"HTTPS request failed: {https_error or 'no response'}",
                           "Install a TLS certificate and serve the site over HTTPS."))
    else:
        out.append(Finding("HTTPS-AVAIL", "HTTPS available", "pass", C, f"HTTPS GET / returned {https_resp.status}."))
        if not https_resp.verified_tls:
            out.append(Finding("HTTPS-CERT", "Browser would not trust the HTTPS certificate", "high", C,
                               "Certificate validation failed; headers were read with verification disabled.",
                               "Serve a certificate from a trusted CA that matches the hostname."))
    if http_resp is None:
        out.append(Finding("HTTP-REDIR", "Plain HTTP port not reachable", "info", C,
                           f"HTTP request failed: {http_error or 'no response'}"))
        return out
    loc = http_resp.header("Location")
    if http_resp.status in (301, 302, 303, 307, 308) and loc:
        target = urlsplit(loc)
        if target.scheme == "https":
            sev, note = ("pass", "permanent") if http_resp.status in (301, 308) else ("low", "temporary")
            if sev == "pass":
                out.append(Finding("HTTP-REDIR", "HTTP redirects to HTTPS", "pass", C, f"HTTP {http_resp.status} -> {loc}"))
            else:
                out.append(Finding("HTTP-REDIR", "HTTP to HTTPS redirect is temporary", "low", C,
                                   f"HTTP {http_resp.status} -> {loc}", "Use a permanent redirect (301 or 308) and add HSTS."))
        else:
            out.append(Finding("HTTP-REDIR", "HTTP does not redirect to HTTPS", "medium", C,
                               f"HTTP {http_resp.status} -> {loc}", "Redirect all HTTP requests to the HTTPS version of the site."))
    else:
        sev = "medium" if https_resp is not None else "high"
        out.append(Finding("HTTP-REDIR", "Site is served over plain HTTP without redirecting", sev, C,
                           f"HTTP GET / returned {http_resp.status} with no redirect to HTTPS.",
                           "Redirect HTTP to HTTPS (301) and enable HSTS."))
    return out


def check_tls(info: TlsInfo, is_ip: bool) -> List[Finding]:
    T = "TLS and certificate"
    if not info.reachable:
        return [Finding("TLS-HANDSHAKE", "TLS handshake failed", "high", T, info.error or "unknown error",
                        "Check that the HTTPS port speaks TLS and the certificate chain is installed.")]
    out: List[Finding] = []
    detail = f"{info.protocol}, {info.cipher} ({info.cipher_bits} bits)"
    if info.protocol in ("TLSv1.3", "TLSv1.2"):
        out.append(Finding("TLS-VERSION", f"Negotiated {info.protocol}", "pass", T, detail))
    else:
        out.append(Finding("TLS-VERSION", f"Outdated protocol negotiated: {info.protocol}", "high", T, detail,
                           "Disable TLS 1.0/1.1 and SSL; support TLS 1.2 and 1.3 only."))
    if info.legacy_accepted:
        out.append(Finding("TLS-LEGACY", "Server still accepts deprecated TLS versions", "medium", T,
                           f"Handshake succeeded with: {', '.join(info.legacy_accepted)}",
                           "Set the minimum protocol to TLS 1.2."))
    elif info.legacy_untested:
        out.append(Finding("TLS-LEGACY", "Legacy protocol support not tested", "info", T, info.legacy_untested))
    else:
        out.append(Finding("TLS-LEGACY", "Deprecated TLS 1.0/1.1 rejected", "pass", T, "Both legacy handshakes were refused."))

    if info.verified is False:
        msg = info.verify_error or "verification failed"
        hint = " (expected when the target is an IP address)" if is_ip and "match" in msg.lower() else ""
        out.append(Finding("TLS-TRUST", "Certificate not trusted", "high", T, f"{msg}{hint}",
                           "Use a certificate from a public CA, valid for the exact hostname, with the full chain."))
    elif info.verified:
        out.append(Finding("TLS-TRUST", "Certificate chain and hostname valid", "pass", T, f"Issuer: {info.issuer}"))

    if info.days_left is not None:
        ev = f"Valid until {info.not_after:%Y-%m-%d} ({info.days_left} days left). Subject: {info.subject}"
        if info.days_left < 0:
            out.append(Finding("TLS-EXPIRY", "Certificate has expired", "critical", T, ev, "Renew the certificate immediately."))
        elif info.days_left < 14:
            out.append(Finding("TLS-EXPIRY", "Certificate expires within 14 days", "high", T, ev, "Renew now and automate renewal."))
        elif info.days_left < 30:
            out.append(Finding("TLS-EXPIRY", "Certificate expires within 30 days", "medium", T, ev, "Schedule renewal; automate it (e.g. ACME)."))
        else:
            out.append(Finding("TLS-EXPIRY", "Certificate expiry is comfortable", "pass", T, ev))
    return out


def check_methods(resp: Optional[Response], error: Optional[str]) -> List[Finding]:
    C = "HTTP methods"
    if resp is None:
        return [Finding("METHODS", "OPTIONS request failed", "info", C, error or "no response")]
    allow = resp.header("Allow") or resp.header("Access-Control-Allow-Methods")
    if not allow:
        return [Finding("METHODS", "Server did not advertise methods", "info", C,
                        f"OPTIONS / returned {resp.status} with no Allow header.")]
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    risky = sorted(methods & {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT", "PATCH", "PROPFIND", "MKCOL"})
    if risky:
        sev = "medium" if {"TRACE", "TRACK", "PUT", "DELETE"} & set(risky) else "low"
        return [Finding("METHODS", f"Risky methods advertised: {', '.join(risky)}", sev, C,
                        f"Allow: {allow} (advertised only; the methods were NOT invoked).",
                        "Disable methods the site does not need, especially TRACE, PUT and DELETE.")]
    return [Finding("METHODS", "Only conventional methods advertised", "pass", C, f"Allow: {allow}")]


_SENSITIVE_PATH = re.compile(r"admin|backup|\.git|\.env|config|private|internal|staging|phpmyadmin|dump|secret", re.I)


def check_robots(resp: Optional[Response]) -> List[Finding]:
    C = "Public metadata files"
    if resp is None or resp.status != 200:
        return [Finding("ROBOTS", "robots.txt not present", "info", C, f"GET /robots.txt -> {resp.status if resp else 'error'}")]
    disallowed = [ln.split(":", 1)[1].strip() for ln in resp.text.splitlines()
                  if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip()]
    hits = [p for p in disallowed if _SENSITIVE_PATH.search(p)]
    if hits:
        return [Finding("ROBOTS", "robots.txt lists sensitive-looking paths", "low", C,
                        f"{len(disallowed)} Disallow rules; sensitive-looking: {', '.join(hits[:10])}. (Paths were not visited.)",
                        "robots.txt is public and not access control. Protect these paths with authentication; avoid advertising them.")]
    return [Finding("ROBOTS", "robots.txt present", "info", C, f"{len(disallowed)} Disallow rules; nothing sensitive-looking.")]


def check_sitemap(resp: Optional[Response]) -> List[Finding]:
    C = "Public metadata files"
    if resp is None or resp.status != 200:
        return [Finding("SITEMAP", "sitemap.xml not present", "info", C, f"GET /sitemap.xml -> {resp.status if resp else 'error'}")]
    n = len(re.findall(r"<loc>", resp.text, re.I))
    kind = "sitemap index" if re.search(r"<sitemapindex", resp.text, re.I) else "sitemap"
    return [Finding("SITEMAP", "sitemap.xml present", "info", C, f"{kind} listing {n} <loc> entries (counted, not crawled).")]


def check_security_txt(resp: Optional[Response], now: Optional[datetime] = None) -> List[Finding]:
    C = "Public metadata files"
    fix = "Publish /.well-known/security.txt (RFC 9116) with Contact and Expires fields so researchers can report issues."
    if resp is None or resp.status != 200:
        return [Finding("SECTXT", "security.txt missing", "low", C,
                        f"GET /.well-known/security.txt -> {resp.status if resp else 'error'}", fix)]
    text = resp.text
    if "contact:" not in text.lower():
        return [Finding("SECTXT", "security.txt has no Contact field", "low", C, "File found but required Contact field absent.", fix)]
    m = re.search(r"^expires:\s*(.+)$", text, re.I | re.M)
    if m:
        try:
            exp = datetime.fromisoformat(m.group(1).strip().replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < (now or datetime.now(timezone.utc)):
                return [Finding("SECTXT", "security.txt has expired", "low", C, f"Expires: {m.group(1).strip()}",
                                "Refresh the Expires field.")]
        except ValueError:
            pass
    else:
        return [Finding("SECTXT", "security.txt has no Expires field", "info", C, "Contact present, Expires missing (required by RFC 9116).",
                        "Add an Expires field.")]
    return [Finding("SECTXT", "security.txt present", "pass", C, "Contact and Expires fields found.")]
