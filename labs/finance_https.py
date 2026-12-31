import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading

from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import (
    build_opener, HTTPSHandler, ProxyHandler
)
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import client_assessor as assessor


class HTTPSLab(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path not in ("/weak", "/fixed"):
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html")

        if self.path == "/fixed":
            self.send_header(
                "Strict-Transport-Security",
                "max-age=31536000"
            )
            self.send_header(
                "Set-Cookie",
                "lab=fictional; Secure; HttpOnly; SameSite=Strict"
            )
        else:
            self.send_header(
                "Set-Cookie",
                "lab=fictional; HttpOnly; SameSite=Strict"
            )

        self.end_headers()
        self.wfile.write(b"<h1>HTTPS Financial Lab</h1>")

    def log_message(self, *args):
        pass


def openssl(*args):
    subprocess.run(
        ["openssl", *args],
        check=True,
        stdout=subprocess.DEVNULL
    )


with tempfile.TemporaryDirectory() as tmp:
    p = Path(tmp)

    ca = str(p / "ca.pem")
    ca_key = str(p / "ca.key")
    cert = str(p / "server.pem")
    key = str(p / "server.key")
    csr = str(p / "server.csr")
    ext = str(p / "extensions.txt")

    openssl(
        "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-days", "365",
        "-subj", "/CN=Workbench Lab CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",

        "-keyout", ca_key, "-out", ca
    )

    openssl(
        "req", "-new", "-newkey", "rsa:2048",
        "-nodes", "-subj", "/CN=localhost",
        "-keyout", key, "-out", csr
    )

    Path(ext).write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"

        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n"

        "extendedKeyUsage=serverAuth\n"
    )

    openssl(
        "x509", "-req", "-in", csr,
        "-CA", ca, "-CAkey", ca_key,
        "-CAcreateserial",
        "-days", "90", "-sha256",
        "-extfile", ext, "-out", cert
    )

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), HTTPSLab
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)

    server.socket = context.wrap_socket(
        server.socket, server_side=True
    )

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    base = f"https://127.0.0.1:{server.server_port}"

    try:
        untrusted = assessor.crawl(
            base + "/weak",
            max_pages=1,
            allow_loopback=True
        )

        trusted_context = ssl.create_default_context(
            cafile=ca
        )

        opener = build_opener(
            ProxyHandler({}),
            assessor.StopRedirect(),
            HTTPSHandler(context=trusted_context)
        )

        results = {}

        with patch.dict(os.environ, {"SSL_CERT_FILE": ca}):
            with patch.object(assessor, "OPENER", opener):
                for mode in ("weak", "fixed"):
                    results[mode] = assessor.crawl(
                        base + "/" + mode,
                        scope_path="/" + mode,
                        max_pages=1,
                        allow_loopback=True
                    )

        weak = {
            f["title"] for f in results["weak"]["findings"]
        }

        fixed = {
            f["title"] for f in results["fixed"]["findings"]
        }

        tls = results["fixed"]["tls"]

        tests = {
            "Untrusted certificate rejected":
                untrusted["tls"]["status"] == "verification_failed"
                and untrusted["pages"][0]["status"] == "error",

            "Trusted certificate accepted":
                tls["status"] == "valid",

            "TLS 1.2 or 1.3 negotiated":
                tls.get("protocol") in ("TLSv1.2", "TLSv1.3"),

            "Certificate expiration inspected":
                80 <= tls.get("days_until_expiry", -1) <= 90,

            "Missing HSTS detected":
                "HSTS header absent" in weak
                and "HSTS header absent" not in fixed,

            "Missing Secure cookie flag detected":
                "Cookie lacks Secure flag" in weak
                and "Cookie lacks Secure flag" not in fixed,

            "HTTPS response validated":
                all(
                    r["pages"][0]["status"] == 200
                    for r in results.values()
                )
        }

        print("\n===== HTTPS SECURITY VALIDATION =====")

        for name, ok in tests.items():
            print(f"{'PASS' if ok else 'FAIL'}: {name}")

        passed = sum(tests.values())

        print(f"\nTests passed: {passed}/{len(tests)}")
        print("TLS:", json.dumps(tls, indent=2))

        output = ROOT / "reports" / "finance-https.json"
        output.parent.mkdir(exist_ok=True)

        output.write_text(json.dumps({
            "synthetic_lab": True,
            "tests": tests,
            "untrusted": untrusted,
            "results": results
        }, indent=2))

        print("Evidence saved:", output)

        if passed != len(tests):
            sys.exit(1)

    finally:
        server.shutdown()
        server.server_close()
