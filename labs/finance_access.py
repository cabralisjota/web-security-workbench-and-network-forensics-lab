import json
import secrets

from datetime import datetime, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler
from urllib.request import (
    Request, HTTPSHandler,
    ProxyHandler, build_opener
)
from urllib.error import HTTPError

from tls_support import local_https


TOKENS = {
    user: secrets.token_urlsafe(24)
    for user in ("alice", "bob", "admin")
}

INVOICES = {
    "A-100": "alice",
    "B-200": "bob"
}


class FinanceAccessLab(BaseHTTPRequestHandler):

    def reply(self, status, body):
        self.send_response(status)
        self.send_header(
            "Content-Type", "application/json"
        )
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):

        parts = self.path.strip("/").split("/")

        if not parts or parts[0] not in ("weak", "fixed"):
            return self.reply(404, {"error": "not found"})

        fixed = parts[0] == "fixed"

        header = self.headers.get("Authorization", "")

        user = next(
            (name for name, token in TOKENS.items()
             if secrets.compare_digest(
                 header, "Bearer " + token
             )),
            None
        )

        if user is None:
            return self.reply(
                401, {"error": "unauthenticated"}
            )

        if len(parts) == 3 and parts[1] == "invoice":

            invoice = parts[2]
            owner = INVOICES.get(invoice)

            if owner is None:
                return self.reply(
                    404, {"error": "not found"}
                )

            if fixed and user != owner:
                return self.reply(
                    403, {"error": "forbidden"}
                )

            return self.reply(
                200, {"invoice": invoice, "owner": owner}
            )

        if parts[1:] == ["admin-report"]:

            if fixed and user != "admin":
                return self.reply(
                    403, {"error": "forbidden"}
                )

            return self.reply(
                200, {"report": "synthetic-admin-report"}
            )

        self.reply(404, {"error": "not found"})

    def log_message(self, *args):
        pass


CASES = [
    ("Alice own invoice", "alice", "invoice/A-100",
     200, 200),

    ("Bob own invoice", "bob", "invoice/B-200",
     200, 200),

    ("Alice cross-account access", "alice",
     "invoice/B-200", 200, 403),

    ("Bob cross-account access", "bob",
     "invoice/A-100", 200, 403),

    ("Customer administrative access", "alice",
     "admin-report", 200, 403),

    ("Authorized administrator", "admin",
     "admin-report", 200, 200),

    ("Unauthenticated access", None,
     "invoice/A-100", 401, 401),

    ("Invalid token", "invalid",
     "invoice/A-100", 401, 401)
]


results = []

with local_https(FinanceAccessLab) as (base, context):

    opener = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context)
    )

    print("\n===== ACCESS CONTROL VALIDATION =====")

    for name, user, route, weak_exp, fixed_exp in CASES:

        observations = {}

        for mode, expected in (
            ("weak", weak_exp),
            ("fixed", fixed_exp)
        ):

            headers = {}

            if user is not None:
                headers["Authorization"] = (
                    "Bearer " + TOKENS.get(user, "invalid")
                )

            req = Request(
                f"{base}/{mode}/{route}",
                headers=headers
            )

            try:
                response = opener.open(req, timeout=5)
            except HTTPError as exc:
                response = exc

            with response:
                status = response.code
                body = json.loads(response.read())

            if expected == 200:
                if route.startswith("invoice/"):
                    invoice = route.split("/")[-1]
                    expected_body = {
                        "invoice": invoice,
                        "owner": INVOICES[invoice]
                    }
                else:
                    expected_body = {
                        "report": "synthetic-admin-report"
                    }
            else:
                expected_body = {
                    "error": (
                        "forbidden" if expected == 403
                        else "unauthenticated"
                    )
                }

            observations[mode] = {
                "expected": expected,
                "observed": status,
                "response": body,
                "passed": (
                    status == expected
                    and body == expected_body
                )
            }

        passed = all(
            item["passed"]
            for item in observations.values()
        )

        results.append({
            "test": name,
            "passed": passed,
            "observations": observations
        })

        print(
            f"{'PASS' if passed else 'FAIL'}: {name}"
        )

        print(
            "  Weak:", observations["weak"]["observed"],
            "| Fixed:", observations["fixed"]["observed"]
        )


passed = sum(r["passed"] for r in results)

print(f"\nPaired tests passed: {passed}/{len(CASES)}")
print("HTTPS requests:", len(CASES) * 2)

output = (
    Path(__file__).resolve().parents[1]
    / "reports"
    / "finance-access.json"
)

output.parent.mkdir(exist_ok=True)

output.write_text(json.dumps({
    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    "synthetic_lab": True,
    "transport": "Verified localhost HTTPS",
    "tests_passed": passed,
    "tests_total": len(CASES),
    "results": results
}, indent=2))

print("Evidence saved:", output)

if passed != len(CASES):
    raise SystemExit(1)
