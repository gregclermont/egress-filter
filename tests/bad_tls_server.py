#!/usr/bin/env python3
"""Local HTTPS server with invalid certificates, to test the insecure flag.

Usage: bad_tls_server.py PORT

Serves on 127.0.0.1 and picks the certificate from the SNI:
    expired.test     expired in 2020
    wrong-host.test  issued for another name
    anything else    self-signed for that name
Needs only the standard library and the openssl command.
"""

import http.server
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

CA_CONFIG = """
[ca]
default_ca = test
[test]
dir = {dir}
new_certs_dir = {dir}
database = {dir}/index.txt
rand_serial = yes
default_md = sha256
policy = policy
copy_extensions = copy
[policy]
commonName = supplied
"""


def make_context(cert_name: str, start: str, end: str) -> ssl.SSLContext:
    """Create a self-signed certificate and return a context serving it."""
    d = Path(tempfile.mkdtemp())
    (d / "index.txt").touch()
    (d / "ca.cnf").write_text(CA_CONFIG.format(dir=d))
    key, csr, cert = d / "key.pem", d / "csr.pem", d / "cert.pem"

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr,
            "-subj", f"/CN={cert_name}", "-addext", f"subjectAltName=DNS:{cert_name}")
    # "openssl ca" is the only command that sets past dates on OpenSSL 3.0
    openssl("ca", "-batch", "-notext", "-selfsign", "-config", d / "ca.cnf", "-keyfile", key,
            "-in", csr, "-out", cert, "-startdate", start, "-enddate", end)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\n")


def main():
    valid = ("20200101000000Z", "20400101000000Z")
    contexts = {
        "expired.test": make_context("expired.test", "20200101000000Z", "20200102000000Z"),
        "wrong-host.test": make_context("other.test", *valid),
    }

    def pick_certificate(sock, server_name, _context):
        if server_name not in contexts:
            contexts[server_name] = make_context(server_name or "none.test", *valid)
        sock.context = contexts[server_name]

    default = make_context("none.test", *valid)
    default.sni_callback = pick_certificate
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.socket = default.wrap_socket(server.socket, server_side=True)
    print("ready", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
