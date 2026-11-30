import os
import subprocess
import ssl
import sys
import tempfile
import threading
from http.server import HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "examples"))
from demo_server import Handler  # noqa: E402

REQUESTS_SEEN = []


class RecordingHandler(Handler):
    def handle_one_request(self):
        super().handle_one_request()
        if getattr(self, "command", None):
            REQUESTS_SEEN.append((self.command, self.path))


def start_http():
    srv = HTTPServer(("127.0.0.1", 0), RecordingHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def make_self_signed(tmp):
    cert, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
    return cert, key


def start_https(tmp):
    cert, key = make_self_signed(tmp)
    srv = HTTPServer(("127.0.0.1", 0), RecordingHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
