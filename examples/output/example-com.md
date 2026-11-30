# Passive web security assessment: example.com

- **Target:** `example.com`
- **Run:** 2026-11-30 15:03 UTC, tool passive-web-audit 0.1.0
- **Mode:** strictly passive (no attacks, payloads or authentication attempts)

## Summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 5 |
| low | 3 |
| info | 6 |
| pass (no issue) | 4 |

## Findings

### [MEDIUM] Site is served over plain HTTP without redirecting

- **ID:** HTTP-REDIR
- **Category:** HTTPS and redirects
- **Evidence:** HTTP GET / returned 200 with no redirect to HTTPS.
- **How to fix:** Redirect HTTP to HTTPS (301) and enable HSTS.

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

### [MEDIUM] HSTS header missing

- **ID:** HDR-HSTS
- **Category:** Security headers
- **Evidence:** No Strict-Transport-Security header.
- **How to fix:** Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.

### [MEDIUM] Server still accepts deprecated TLS versions

- **ID:** TLS-LEGACY
- **Category:** TLS and certificate
- **Evidence:** Handshake succeeded with: TLSv1.0, TLSv1.1
- **How to fix:** Set the minimum protocol to TLS 1.2.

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

### [INFO] No cookies set on the landing page

- **ID:** COOKIE-NONE
- **Category:** Cookies
- **Evidence:** No Set-Cookie header on the root response.

### [INFO] Server did not advertise methods

- **ID:** METHODS
- **Category:** HTTP methods
- **Evidence:** OPTIONS / returned 405 with no Allow header.

### [INFO] Server banner reveals software name

- **ID:** INFO-SERVER
- **Category:** Information disclosure
- **Evidence:** Server: cloudflare
- **How to fix:** Optional: remove or genericise the Server header.

### [INFO] robots.txt not present

- **ID:** ROBOTS
- **Category:** Public metadata files
- **Evidence:** GET /robots.txt -> 404

### [INFO] sitemap.xml not present

- **ID:** SITEMAP
- **Category:** Public metadata files
- **Evidence:** GET /sitemap.xml -> 404

### [INFO] Permissions-Policy missing

- **ID:** HDR-PERM
- **Category:** Security headers
- **Evidence:** No Permissions-Policy header.
- **How to fix:** Restrict powerful browser features, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.

## Checks passed

- HTTPS available: HTTPS GET / returned 200.
- Certificate expiry is comfortable: Valid until 2027-02-22 (84 days left). Subject: commonName=example.com
- Certificate chain and hostname valid: Issuer: countryName=US, organizationName=SSL Corporation, commonName=Cloudflare TLS Issuing ECC CA 3
- Negotiated TLSv1.3: TLSv1.3, TLS_AES_256_GCM_SHA384 (256 bits)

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

### Requests made

| # | Method | URL | Status | Note |
|---|---|---|---|---|
| 1 | GET | https://example.com/ | 200 |  |
| 2 | GET | http://example.com/ | 200 |  |
| 3 | OPTIONS | https://example.com/ | 405 |  |
| 4 | GET | https://example.com/robots.txt | 404 |  |
| 5 | GET | https://example.com/sitemap.xml | 404 |  |
| 6 | GET | https://example.com/.well-known/security.txt | 404 |  |
