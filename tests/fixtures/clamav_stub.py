"""Offline HTTPS ClamAV contract fixture. Run only on the local test host."""

import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import sys

state = Path(sys.argv[1])
token = (state / "av-fixture-token").read_text()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/scan":
            self.send_error(404)
            return
        if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
            self.send_error(401)
            return
        if self.headers.get("Content-Type") != "application/octet-stream":
            self.send_error(415)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 10485760:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        if b"X-Scanner-CI: reject-this-fixture" in body:
            result = b'{"verdict":"infected"}'
        else:
            result = b'{"verdict":"clean"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    def log_message(self, *_args):
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(state / "server.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
(state / "av-port").write_text(str(server.server_port))
server.serve_forever()
