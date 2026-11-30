import unittest

from passive_audit.client import PassiveClient


class HostlessUrlTests(unittest.TestCase):
    def test_url_without_host_fails_before_any_request_is_logged(self):
        client = PassiveClient(delay=0)
        with self.assertRaises(ValueError):
            client.fetch("http:///")
        self.assertEqual(client.log, [])


if __name__ == "__main__":
    unittest.main()
