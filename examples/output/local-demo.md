# Passive web security assessment: 127.0.0.1

- **Target:** `127.0.0.1` (IP address)
- **Run:** 2026-11-30 15:03 UTC, tool passive-web-audit 0.1.0
- **Mode:** strictly passive (no attacks, payloads or authentication attempts)

## Summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 1 |
| medium | 4 |
| low | 6 |
| info | 2 |
| pass (no issue) | 0 |

## Findings

### [HIGH] Site is served over plain HTTP without redirecting

- **ID:** HTTP-REDIR
- **Category:** HTTPS and redirects
- **Evidence:** HTTP GET / returned 200 with no redirect to HTTPS.
- **How to fix:** Redirect HTTP to HTTPS (301) and enable HSTS.

### [MEDIUM] Cookie 'PHPSESSID' missing flags: HttpOnly, SameSite

- **ID:** COOKIE-PHPSESSID
- **Category:** Cookies
- **Evidence:** Set-Cookie: PHPSESSID=<redacted>; Path=/
- **How to fix:** Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on the cookie; HttpOnly is essential for session cookies.

### [MEDIUM] Risky methods advertised: DELETE, PUT, TRACE

- **ID:** METHODS
- **Category:** HTTP methods
- **Evidence:** Allow: GET, HEAD, OPTIONS, TRACE, PUT, DELETE (advertised only; the methods were NOT invoked).
- **How to fix:** Disable methods the site does not need, especially TRACE, PUT and DELETE.

### [MEDIUM] Content-Security-Policy missing

- **ID:** HDR-CSP
- **Category:** Security headers
- **Evidence:** No Content-Security-Policy header.
- **How to fix:** Define a CSP that limits script and frame sources, e.g. `default-src 'self'`, then tighten per page.

### [MEDIUM] Clickjacking protection missing

- **ID:** HDR-FRAME
- **Category:** Security headers
- **Evidence:** Neither X-Frame-Options nor CSP frame-ancestors is set.
- **How to fix:** Send `X-Frame-Options: DENY` (or SAMEORIGIN) or `Content-Security-Policy: frame-ancestors 'none'`.

### [LOW] Server banner reveals software version

- **ID:** INFO-SERVER
- **Category:** Information disclosure
- **Evidence:** Server: Apache/2.4.29 
- **How to fix:** Hide the version (e.g. `server_tokens off` in nginx, `ServerTokens Prod` in Apache).

### [LOW] X-Powered-By header discloses technology

- **ID:** INFO-X-POWERED-BY
- **Category:** Information disclosure
- **Evidence:** X-Powered-By: PHP/7.2.1
- **How to fix:** Remove the X-Powered-By header at the application or proxy layer.

### [LOW] robots.txt lists sensitive-looking paths

- **ID:** ROBOTS
- **Category:** Public metadata files
- **Evidence:** 2 Disallow rules; sensitive-looking: /admin/, /backup/. (Paths were not visited.)
- **How to fix:** robots.txt is public and not access control. Protect these paths with authentication; avoid advertising them.

### [LOW] security.txt missing

- **ID:** SECTXT
- **Category:** Public metadata files
- **Evidence:** GET /.well-known/security.txt -> 404
- **How to fix:** Publish /.well-known/security.txt (RFC 9116) with Contact and Expires fields so researchers can report issues.

### [LOW] Referrer-Policy missing

- **ID:** HDR-REF
- **Category:** Security headers
- **Evidence:** No Referrer-Policy header.
- **How to fix:** Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).

### [LOW] X-Content-Type-Options missing

- **ID:** HDR-XCTO
- **Category:** Security headers
- **Evidence:** Header absent or not `nosniff`.
- **How to fix:** Send `X-Content-Type-Options: nosniff`.

### [INFO] sitemap.xml not present

- **ID:** SITEMAP
- **Category:** Public metadata files
- **Evidence:** GET /sitemap.xml -> 404

### [INFO] Permissions-Policy missing

- **ID:** HDR-PERM
- **Category:** Security headers
- **Evidence:** No Permissions-Policy header.
- **How to fix:** Restrict powerful browser features, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.

## Methodology

This assessment is **passive**. The tool reads what any visitor's browser can read, and nothing else. It sends only `GET`, `HEAD` and `OPTIONS` requests to the site root and four standard public files (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`), and performs TLS handshakes. It cannot send request bodies, so it cannot submit forms, log in, or deliver payloads. Request volume is capped and rate limited.

**What was tested**

- Security response headers on the landing page (HSTS, CSP, framing, nosniff, Referrer-Policy, Permissions-Policy, CORS)
- HTTPS availability and HTTP to HTTPS redirect behaviour
- TLS protocol version, cipher, certificate validity, hostname match and expiry (ordinary handshakes only)
- Whether deprecated TLS 1.0/1.1 handshakes are accepted (handshake only, no data sent)
- Cookie flags on the landing page response (Secure, HttpOnly, SameSite)
- Information disclosure in response headers and banners
- robots.txt, sitemap.xml and /.well-known/security.txt (read, not crawled)
- HTTP methods the server advertises via OPTIONS (advertised methods are never invoked)

**What was not tested**

- Application logic, authentication, authorisation and session handling
- Injection flaws (SQL, XSS, command, etc.): no payloads are ever sent
- Forms, APIs behind login, or any state-changing request (POST/PUT/DELETE are impossible in this tool)
- Directory or file discovery, brute forcing, fuzzing, port scanning
- Software vulnerabilities in specific versions (versions are reported, not exploited or probed)
- Anything beyond the site root and four standard public files

A clean report means the checked configuration looked sound. It is not a guarantee that the site has no vulnerabilities. A full penetration test needs written authorisation and active testing.

**Notes**

- HTTPS was not probed because a custom http:// port was given.
- Target is an IP address: certificate hostname checks and virtual-host content may differ from the real domain. Prefer scanning the hostname.

### Requests made

| # | Method | URL | Status | Note |
|---|---|---|---|---|
| 1 | GET | http://127.0.0.1:8099/ | 200 |  |
| 2 | OPTIONS | http://127.0.0.1:8099/ | 200 |  |
| 3 | GET | http://127.0.0.1:8099/robots.txt | 200 |  |
| 4 | GET | http://127.0.0.1:8099/sitemap.xml | 404 |  |
| 5 | GET | http://127.0.0.1:8099/.well-known/security.txt | 404 |  |
