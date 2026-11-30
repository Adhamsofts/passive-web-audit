# passive-web-audit

A strictly **passive** web security posture checker. Give it a URL or an IP address and it reports where the weaknesses and risks are: missing security headers, TLS and certificate problems, weak cookies, information leaks, and more. It never attacks anything.

Pure Python standard library. No dependencies. Python 3.9+.

![Terminal output of a real run](docs/demo.png)

A real scan of the bundled deliberately weak demo server (`examples/demo_server.py`), first lines of the console report.

> ## Legal note: read before use
> This tool is passive: it only makes ordinary `GET`, `HEAD` and `OPTIONS` requests to a site's root and a few standard public files, and performs TLS handshakes. It sends no payloads, fuzzing, form submissions, logins or brute force.
> **Even passive scanning must only be done against sites you own or have explicit written permission to assess.** You are responsible for how you use it. The CLI refuses to run unless you pass `--authorized` to confirm this. The software is provided as is, without warranty (see LICENSE).

## Quick start

```bash
git clone https://github.com/Adhamsofts/passive-web-audit
cd passive-web-audit
python -m passive_audit example.com --authorized --markdown report.md --json report.json
```

Or install the `passive-audit` command with `pip install .`.

Input can be `example.com`, `https://example.com/any/path`, `203.0.113.7`, `[2001:db8::1]` or `http://127.0.0.1:8080`. Paths are ignored (only the site root is assessed) and URLs carrying credentials are rejected.

Options: `--json FILE`, `--markdown FILE`, `--timeout`, `--delay` (seconds between requests, default 0.5), `--fail-on {critical,high,medium,low,info}` (exit status 1 if a finding that severe exists, useful in CI).

## What it checks

| Area | Checks |
|---|---|
| Security headers | HSTS (and strength), Content-Security-Policy (and weak directives), clickjacking protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, risky CORS |
| HTTPS | Is HTTPS available, does HTTP redirect to it, is the redirect permanent |
| TLS | Negotiated protocol and cipher, certificate trust and hostname match, expiry (critical if expired, warnings at 30 and 14 days), whether TLS 1.0/1.1 handshakes are still accepted |
| Cookies | `Secure`, `HttpOnly`, `SameSite` on the landing page (cookie values are never printed) |
| Disclosure | `Server` version, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` and similar banners |
| Public files | `robots.txt` (sensitive-looking Disallow paths, not visited), `sitemap.xml` (entries counted, not crawled), `/.well-known/security.txt` (Contact, Expires) |
| Methods | Methods advertised via `OPTIONS` (TRACE, PUT, DELETE...). They are reported, never invoked |

Severities: `critical`, `high`, `medium`, `low`, `info`, plus `pass` for checks that are fine. Every finding has an ID, evidence and a fix.

## Output

- **Console report** for quick reading.
- **JSON** (`--json`) for automation and dashboards.
- **Markdown** (`--markdown`) client-ready report: summary, each finding with severity, evidence and how to fix it, passed checks, a methodology section (what was and was not tested), and a table of every request that was made.

Real examples are in [`examples/output/`](examples/output): a run against a deliberately misconfigured local server (`local-demo.*`) and a run against example.com (`example-com.*`).

## How passivity is enforced

Passivity is a property of the code structure, not a promise:

1. `passive_audit/client.py` is the only module that speaks HTTP, and `tls.py` the only one that opens sockets. A test parses every module's imports (AST) and fails if any other file imports a network library.
2. The client only knows `GET`, `HEAD`, `OPTIONS`. Any other method raises `PassivityViolation`. The request function has no body parameter, so a POST payload cannot be expressed.
3. The first request of every fetch must be `/` or one of three well-known files (`robots.txt`, `sitemap.xml`, `security.txt`), with no query string. Anything else raises `PassivityViolation` before a socket is opened. Redirects are followed manually, GET only, within the same hostname, at most 5 hops.
4. Hard cap of 30 requests per scan and a delay between requests.
5. Every request is logged and printed in the report. An integration test runs a local server and asserts that only those methods and paths ever arrived.

## Architecture

```
passive_audit/
  target.py    parse and validate URL / host / IP
  client.py    the single passive HTTP choke point
  tls.py       TLS handshake inspection
  checks.py    pure functions: responses in, findings out (no network)
  scanner.py   orchestration
  report.py    console, JSON, Markdown
  cli.py       command line
examples/demo_server.py   deliberately weak local server for demos and tests
```

Because `checks.py` is pure, each rule is unit tested without a network.

## Tests

```bash
python -m unittest discover -v
```

37 tests cover input validation, every check, the passivity guarantees, and end-to-end scans against a local HTTP server and a local TLS server with a self-signed certificate (the TLS test needs `openssl` and is skipped without it).

## Demo without touching anyone else's site

```bash
python examples/demo_server.py 8099 &
python -m passive_audit http://127.0.0.1:8099 --authorized --markdown demo.md
```

## Limits

A passive scan sees configuration, not application logic. It cannot find injection flaws, broken access control or logic bugs, and a clean report is not proof of security. Those need an authorised, active penetration test. Reports state this explicitly. If you scan an IP address, certificate hostname checks and virtual-host content may not match the real domain; prefer the hostname.

## License

MIT
