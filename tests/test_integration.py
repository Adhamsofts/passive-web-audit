import json
import shutil
import tempfile
import unittest

from passive_audit.client import PassiveClient
from passive_audit.report import to_console, to_dict, to_json, to_markdown
from passive_audit.scanner import scan
from passive_audit.target import parse_target
from tests import helpers


def ids(res, severity=None):
    return {f.id for f in res.findings if severity in (None, f.severity)}


class LocalHttpScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        helpers.REQUESTS_SEEN.clear()
        cls.srv = helpers.start_http()
        port = cls.srv.server_address[1]
        cls.res = scan(parse_target(f"http://127.0.0.1:{port}"), PassiveClient(delay=0, timeout=3))

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_finds_expected_issues(self):
        found = ids(self.res)
        for fid in ("HDR-CSP", "HDR-FRAME", "INFO-SERVER", "INFO-X-POWERED-BY", "COOKIE-PHPSESSID",
                    "METHODS", "ROBOTS", "SECTXT", "HTTP-REDIR"):
            self.assertIn(fid, found)
        self.assertNotIn("HDR-HSTS", found)   # HSTS is not meaningful over plain HTTP

    def test_only_passive_requests_reached_server(self):
        methods = {m for m, _ in helpers.REQUESTS_SEEN}
        paths = {p for _, p in helpers.REQUESTS_SEEN}
        self.assertTrue(methods <= {"GET", "HEAD", "OPTIONS"}, methods)
        self.assertTrue(paths <= {"/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"}, paths)

    def test_reports_render(self):
        data = json.loads(to_json(self.res))
        self.assertEqual(data["target"]["host"], "127.0.0.1")
        self.assertIn("requests", data)
        md = to_markdown(self.res)
        for needle in ("## Methodology", "What was not tested", "How to fix", "[MEDIUM]", "### Requests made"):
            self.assertIn(needle, md)
        self.assertIn("requests made", to_console(self.res))
        self.assertNotIn("abc123", md + to_json(self.res))   # cookie value never leaks into reports


@unittest.skipUnless(shutil.which("openssl"), "openssl needed to make a test certificate")
class LocalTlsScan(unittest.TestCase):
    def test_self_signed_certificate_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = helpers.start_https(tmp)
            try:
                port = srv.server_address[1]
                res = scan(parse_target(f"https://127.0.0.1:{port}"), PassiveClient(delay=0, timeout=3))
            finally:
                srv.shutdown()
        self.assertIn("TLS-TRUST", ids(res, "high"))
        self.assertIn("HTTPS-CERT", ids(res, "high"))
        self.assertIn("TLS-VERSION", ids(res, "pass"))
        self.assertIn("HDR-HSTS", ids(res))   # HTTPS page: HSTS missing is reported


class UnreachableTarget(unittest.TestCase):
    def test_closed_port(self):
        res = scan(parse_target("http://127.0.0.1:1"), PassiveClient(delay=0, timeout=2))
        self.assertIn("REACH", ids(res))


if __name__ == "__main__":
    unittest.main()
