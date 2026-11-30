import unittest
from datetime import datetime, timedelta, timezone

from passive_audit import checks
from passive_audit.client import Response
from passive_audit.tls import TlsInfo


def resp(headers=(), status=200, body=b""):
    return Response("https://x/", "GET", status, "OK", list(headers), body, verified_tls=True)


def by_id(findings, fid):
    return next(f for f in findings if f.id == fid)


class HeaderTests(unittest.TestCase):
    def test_all_missing(self):
        f = checks.check_security_headers(resp(), https=True)
        for fid in ("HDR-HSTS", "HDR-CSP", "HDR-FRAME", "HDR-XCTO", "HDR-REF"):
            self.assertNotEqual(by_id(f, fid).severity, "pass", fid)
        self.assertEqual(by_id(f, "HDR-HSTS").severity, "medium")

    def test_good_headers_pass(self):
        h = [("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
             ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
             ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
             ("Permissions-Policy", "camera=()")]
        f = checks.check_security_headers(resp(h), https=True)
        self.assertTrue(all(x.severity == "pass" for x in f), [(x.id, x.severity) for x in f])

    def test_weak_csp_and_short_hsts(self):
        h = [("Strict-Transport-Security", "max-age=100"), ("Content-Security-Policy", "script-src 'unsafe-inline' *")]
        f = checks.check_security_headers(resp(h), https=True)
        self.assertEqual(by_id(f, "HDR-HSTS").severity, "low")
        self.assertEqual(by_id(f, "HDR-CSP").severity, "low")

    def test_hsts_not_required_over_http(self):
        f = checks.check_security_headers(resp(), https=False)
        self.assertFalse(any(x.id == "HDR-HSTS" for x in f))

    def test_cors_wildcard_with_credentials(self):
        h = [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
        self.assertEqual(by_id(checks.check_security_headers(resp(h), True), "HDR-CORS").severity, "high")


class DisclosureTests(unittest.TestCase):
    def test_versioned_banner(self):
        f = checks.check_disclosure(resp([("Server", "nginx/1.14.0"), ("X-Powered-By", "PHP/7.2")]))
        self.assertEqual(by_id(f, "INFO-SERVER").severity, "low")
        self.assertEqual(by_id(f, "INFO-X-POWERED-BY").severity, "low")

    def test_clean(self):
        self.assertEqual(checks.check_disclosure(resp())[0].severity, "pass")


class CookieTests(unittest.TestCase):
    def test_session_cookie_missing_flags(self):
        f = checks.check_cookies(resp([("Set-Cookie", "PHPSESSID=secretvalue; Path=/")]), https=True)
        self.assertEqual(f[0].severity, "medium")
        self.assertIn("Secure", f[0].title)
        self.assertNotIn("secretvalue", f[0].evidence)   # values are never echoed

    def test_good_cookie(self):
        f = checks.check_cookies(resp([("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")]), https=True)
        self.assertEqual(f[0].severity, "pass")

    def test_samesite_none_needs_secure(self):
        f = checks.check_cookies(resp([("Set-Cookie", "pref=1; HttpOnly; SameSite=None")]), https=False)
        self.assertEqual(f[0].severity, "medium")


class MethodAndFileTests(unittest.TestCase):
    def test_risky_methods(self):
        f = checks.check_methods(resp([("Allow", "GET, OPTIONS, TRACE, DELETE")]), None)
        self.assertEqual(f[0].severity, "medium")
        self.assertIn("NOT invoked", f[0].evidence)

    def test_robots_sensitive(self):
        f = checks.check_robots(resp(body=b"User-agent: *\nDisallow: /admin/\nDisallow: /img/\n"))
        self.assertEqual(f[0].severity, "low")

    def test_sitemap_counts(self):
        f = checks.check_sitemap(resp(body=b"<urlset><url><loc>a</loc></url><url><loc>b</loc></url></urlset>"))
        self.assertIn("2", f[0].evidence)

    def test_security_txt_states(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(checks.check_security_txt(resp(status=404), now)[0].severity, "low")
        ok = resp(body=b"Contact: mailto:a@b.c\nExpires: 2027-01-01T00:00:00Z\n")
        self.assertEqual(checks.check_security_txt(ok, now)[0].severity, "pass")
        old = resp(body=b"Contact: mailto:a@b.c\nExpires: 2025-01-01T00:00:00Z\n")
        self.assertIn("expired", checks.check_security_txt(old, now)[0].title)


class HttpsTests(unittest.TestCase):
    def test_no_https(self):
        http = Response("http://x/", "GET", 200, "OK", [], b"")
        f = checks.check_https_and_redirect(None, "refused", http, None, "x")
        self.assertEqual(by_id(f, "HTTPS-AVAIL").severity, "high")
        self.assertEqual(by_id(f, "HTTP-REDIR").severity, "high")

    def test_good_redirect(self):
        https = resp()
        http = Response("http://x/", "GET", 301, "", [("Location", "https://x/")], b"")
        f = checks.check_https_and_redirect(https, None, http, None, "x")
        self.assertTrue(all(x.severity == "pass" for x in f))

    def test_redirect_to_http_flagged_and_temporary(self):
        http = Response("http://x/", "GET", 302, "", [("Location", "https://x/")], b"")
        self.assertEqual(checks.check_https_and_redirect(resp(), None, http, None, "x")[-1].severity, "low")


class TlsTests(unittest.TestCase):
    def info(self, days, proto="TLSv1.3"):
        now = datetime.now(timezone.utc)
        return TlsInfo(reachable=True, verified=True, protocol=proto, cipher="X", cipher_bits=256,
                       subject="CN=x", issuer="CN=ca", not_after=now + timedelta(days=days), days_left=days)

    def test_expiry_levels(self):
        for days, sev in [(-1, "critical"), (5, "high"), (20, "medium"), (90, "pass")]:
            with self.subTest(days=days):
                self.assertEqual(by_id(checks.check_tls(self.info(days), False), "TLS-EXPIRY").severity, sev)

    def test_old_protocol(self):
        self.assertEqual(by_id(checks.check_tls(self.info(90, "TLSv1"), False), "TLS-VERSION").severity, "high")

    def test_legacy_accepted(self):
        i = self.info(90)
        i.legacy_accepted = ["TLSv1.0"]
        self.assertEqual(by_id(checks.check_tls(i, False), "TLS-LEGACY").severity, "medium")

    def test_untrusted(self):
        i = self.info(90)
        i.verified, i.verify_error = False, "self-signed certificate"
        self.assertEqual(by_id(checks.check_tls(i, False), "TLS-TRUST").severity, "high")


if __name__ == "__main__":
    unittest.main()
