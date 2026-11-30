"""A deliberately misconfigured local web server, used as a safe demo target.

Run:  python examples/demo_server.py        (listens on 127.0.0.1:8099)
"""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def _send(self, code, body=b"", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Powered-By", "PHP/7.2.1")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, b"hello", [("Set-Cookie", "PHPSESSID=abc123; Path=/")])
        elif self.path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n")
        else:
            self._send(404)

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self._send(200, extra=[("Allow", "GET, HEAD, OPTIONS, TRACE, PUT, DELETE")])

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    print(f"demo server on http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
