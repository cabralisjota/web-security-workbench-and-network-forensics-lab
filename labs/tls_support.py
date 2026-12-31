import ssl
import subprocess
import tempfile
import threading

from pathlib import Path
from contextlib import contextmanager
from http.server import ThreadingHTTPServer


def openssl(*args):
    subprocess.run(
        ["openssl", *args],
        check=True,
        capture_output=True
    )


@contextmanager
def local_https(handler):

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
            "-keyout", ca_key,
            "-out", ca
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
            "-CAcreateserial", "-days", "90",
            "-sha256", "-extfile", ext,
            "-out", cert
        )

        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), handler
        )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)

        server.socket = context.wrap_socket(
            server.socket, server_side=True
        )

        worker = threading.Thread(
            target=server.serve_forever,
            daemon=True
        )
        worker.start()

        client_context = ssl.create_default_context(
            cafile=ca
        )

        try:
            yield (
                f"https://127.0.0.1:{server.server_port}",
                client_context
            )
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)
