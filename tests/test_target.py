import unittest
from passive_audit.target import parse_target, TargetError


class TargetTests(unittest.TestCase):
    def test_bare_domain(self):
        t = parse_target("Example.COM")
        self.assertEqual((t.host, t.is_ip, t.https_port, t.http_port), ("example.com", False, 443, 80))

    def test_url_with_path_is_reduced_to_host(self):
        t = parse_target("https://example.com/a/b?x=1#f")
        self.assertEqual(t.host, "example.com")
        self.assertEqual((t.https_port, t.http_port), (443, 80))

    def test_ipv4_and_ipv6(self):
        self.assertTrue(parse_target("203.0.113.7").is_ip)
        t = parse_target("[2001:db8::1]")
        self.assertTrue(t.is_ip)
        self.assertEqual(t.host, "2001:db8::1")

    def test_custom_http_port(self):
        t = parse_target("http://127.0.0.1:8080")
        self.assertEqual((t.http_port, t.https_port), (8080, None))

    def test_rejects_bad_input(self):
        for bad in ["", "   ", "ftp://example.com", "user:pw@example.com", "https://user:pw@example.com",
                    "exa mple.com", "http://", "example.com:99999", "-bad.example.com", "nodots"]:
            with self.subTest(bad=bad):
                with self.assertRaises(TargetError):
                    parse_target(bad)

    def test_idn(self):
        self.assertEqual(parse_target("bücher.example").host, "xn--bcher-kva.example")


if __name__ == "__main__":
    unittest.main()
