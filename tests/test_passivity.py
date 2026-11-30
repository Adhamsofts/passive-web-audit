"""These tests pin down the core promise: the tool cannot do anything but passive reads."""

import ast
import pathlib
import unittest

from passive_audit import client as client_mod
from passive_audit.client import PassiveClient, PassivityViolation

PKG = pathlib.Path(client_mod.__file__).parent
FORBIDDEN_EVERYWHERE = {"requests", "urllib3", "urllib.request", "ftplib", "smtplib", "telnetlib", "subprocess",
                        "aiohttp", "httpx", "paramiko", "scapy"}
NETWORK_ONLY_IN = {"http.client": {"client.py"}, "socket": {"tls.py"}}


def imports(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom):
            yield node.module or ""


class PassivityTests(unittest.TestCase):
    def test_network_libraries_only_in_choke_points(self):
        for path in PKG.glob("*.py"):
            for mod in imports(path):
                self.assertNotIn(mod, FORBIDDEN_EVERYWHERE, f"{path.name} imports {mod}")
                if mod in NETWORK_ONLY_IN:
                    self.assertIn(path.name, NETWORK_ONLY_IN[mod], f"{path.name} imports {mod}")

    def test_only_read_methods_allowed(self):
        self.assertEqual(client_mod.ALLOWED_METHODS, {"GET", "HEAD", "OPTIONS"})
        c = PassiveClient(delay=0)
        for m in ("POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"):
            with self.assertRaises(PassivityViolation):
                c.fetch("http://127.0.0.1:9/", m)

    def test_path_allow_list(self):
        c = PassiveClient(delay=0)
        for bad in ("http://127.0.0.1:9/admin", "http://127.0.0.1:9/login", "http://127.0.0.1:9/?q=1",
                    "http://127.0.0.1:9/robots.txt?x=1", "ftp://127.0.0.1/", "file:///etc/passwd"):
            with self.subTest(url=bad):
                with self.assertRaises(PassivityViolation):
                    c.fetch(bad)
        self.assertEqual(c.log, [])   # nothing was even attempted

    def test_no_request_body_parameter(self):
        src = (PKG / "client.py").read_text()
        self.assertNotIn("body=", src.split("conn.request(")[1].split(")")[0])

    def test_request_budget(self):
        from passive_audit.client import BudgetExceeded
        c = PassiveClient(delay=0, max_requests=0)
        with self.assertRaises(BudgetExceeded):
            c.fetch("http://127.0.0.1:9/")


if __name__ == "__main__":
    unittest.main()
