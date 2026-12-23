"""A small application whose TLS comes from the OpenSSL its image ships.

It sets no TLS preference beyond a TLS 1.2 minimum, so what it negotiates is
what that OpenSSL release does by default.
"""

import http.client
import http.server
import json
import os
import ssl

BUNDLE = os.environ["PQC_CA_BUNDLE"]


def context(purpose):
    result = ssl.create_default_context(purpose, cafile=BUNDLE)
    result.minimum_version = ssl.TLSVersion.TLSv1_2
    return result


def check_api():
    connection = http.client.HTTPSConnection(
        os.environ["PQC_API_ADDRESS"], timeout=20, context=context(ssl.Purpose.SERVER_AUTH))
    try:
        connection.request("GET", "/orders/o-1")
        response = connection.getresponse()
        body = response.read()
        if response.status != 200:
            raise OSError(f"GET /orders/o-1 returned status {response.status} and {body!r}")
        return json.loads(body)
    finally:
        connection.close()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, body):
        encoded = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, {"ok": True})
        elif self.path == "/status":
            self.reply(200, {"library": ssl.OPENSSL_VERSION})
        else:
            self.reply(404, {"error": f"no such path: {self.path}"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/check/api":
            self.reply(404, {"error": f"no such path: {self.path}"})
            return
        try:
            self.reply(200, {"dependency": "api", "ok": True, "result": check_api(), "attempts": 1})
        except (OSError, http.client.HTTPException, ValueError) as error:
            self.reply(502, {"dependency": "api", "ok": False, "error": f"{type(error).__name__}: {error}", "attempts": 1})


if __name__ == "__main__":
    listener = context(ssl.Purpose.CLIENT_AUTH)
    listener.load_cert_chain(os.environ["PQC_TLS_CERT"], os.environ["PQC_TLS_KEY"])
    # A caller certificate is requested, and one that is presented must verify.
    listener.verify_mode = ssl.CERT_OPTIONAL
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Handler)
    # The handshake runs in the connection's own thread, on its first read.
    server.socket = listener.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()
