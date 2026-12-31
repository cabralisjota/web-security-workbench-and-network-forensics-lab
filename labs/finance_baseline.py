import json
import sys
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import client_assessor as assessor


class FinanceLab(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path not in ("/weak", "/fixed"):
            self.send_error(404)
            return

        fixed = self.path == "/fixed"
        method = "POST" if fixed else "GET"

        self.send_response(200)
        self.send_header("Content-Type", "text/html")

        if fixed:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'"
            )
            self.send_header(
                "X-Content-Type-Options", "nosniff"
            )
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Set-Cookie",
                "lab=fictional; HttpOnly; SameSite=Strict"
            )
        else:
            self.send_header(
                "Set-Cookie", "lab=fictional"
            )

        self.end_headers()

        page = f"""
        <h1>Fictional Financial Services Lab</h1>
        <p>Local security training only.</p>
        <form method="{method}">
            <input name="username">
            <input type="password" name="password">
        </form>
        """

        self.wfile.write(page.encode())

    def log_message(self, *args):
        pass


EXPECTED = [
    "Content Security Policy absent",
    "MIME sniffing protection absent",
    "Frame embedding policy absent",
    "Referrer Policy absent",
    "Cookie lacks HttpOnly flag",
    "Cookie lacks explicit SameSite policy",
    "Password form uses GET"
]

server = ThreadingHTTPServer(
    ("127.0.0.1", 0), FinanceLab
)

thread = threading.Thread(
    target=server.serve_forever, daemon=True
)
thread.start()

base = f"http://127.0.0.1:{server.server_port}"

try:
    results = {}

    for mode in ("weak", "fixed"):
        results[mode] = assessor.crawl(
            base + "/" + mode,
            scope_path="/" + mode,
            max_pages=1,
            allow_loopback=True
        )

        if results[mode]["pages"][0]["status"] != 200:
            raise RuntimeError("HTTP assessment failed")

    weak = {f["title"] for f in results["weak"]["findings"]}
    fixed = {f["title"] for f in results["fixed"]["findings"]}

    passed = 0

    print("\n===== FINANCE LAB VALIDATION =====")

    for name in EXPECTED:
        ok = name in weak and name not in fixed
        passed += int(ok)
        print(f"{'PASS' if ok else 'FAIL'}: {name}")

    print(f"\nControls validated: {passed}/{len(EXPECTED)}")
    print("HTTP requests: localhost only")

    output = ROOT / "reports" / "finance-baseline.json"
    output.parent.mkdir(exist_ok=True)

    evidence = {
        "synthetic_lab": True,
        "controls_passed": passed,
        "controls_total": len(EXPECTED),
        "results": results
    }

    output.write_text(json.dumps(evidence, indent=2))

    print("Evidence saved:", output)

    if passed != len(EXPECTED):
        sys.exit(1)

finally:
    server.shutdown()
    server.server_close()
