import json
import gzip
import uuid
import base64
import hashlib
import tempfile

from pathlib import Path
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler

from labs.tls_support import local_https
from core.assessment import Assessment
from core.evidence import EvidenceRef

LIMIT = 32768
CASES = []


def secret():
    return "wbcanary" + uuid.uuid4().hex


def js(value):
    return json.dumps(value).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add(name, body, secrets, mime="application/json",
        expected=True, length=True, encoding=None,
        status=200):

    if isinstance(body, str):
        body = body.encode()

    CASES.append(dict(
        name=name, body=body, secrets=secrets,
        mime=mime, expected=expected,
        length=length, encoding=encoding,
        status=status
    ))


for field in (
    "password", "api_key", "session_id",
    "access_token", "refresh_token", "authorization"
):
    s = secret()
    add(field, js({field: s}), [s])

s = secret()
add("json_key", js({s: "value"}), [s])

s = secret()
add("nested_json", js({
    "users": [{"credentials": {"password": s}}]
}), [s])

s = secret() + "@example.invalid"
add("fictional_email", js({"email": s}), [s])

s = secret()
add("financial_reference", js({"account": s}), [s])

for name, template in (
    ("html_attribute_value",
     '<input type="password" value="{}">'),
    ("html_attribute_name",
     '<div {}="value"></div>'),
    ("html_tag_name",
     '<{0}></{0}>'),
    ("html_comment",
     '<!-- {} --><p>Normal</p>'),
    ("url_credentials",
     '<a href="https://user:{}@example.invalid/">Link</a>')
):
    s = secret()
    add(name, template.format(s), [s], "text/html")

parts = [secret(), secret(), secret()]
token = ".".join(parts)

add("jwt_like_token", js({"token": token}), parts)

s = secret()
add("malformed_json", '{"password":"' + s,
    [s], expected=False)

add("partial_jwt", '{"token":"' + ".".join(parts[:2]),
    parts[:2], expected=False)

s = secret()
body = (
    b'{"token":"'
    + b"A" * (LIMIT - 30)
    + s.encode()
    + b'"}'
)

add("declared_size_limit", body, [s], expected=False)

add("streaming_size_limit", body, [s],
    expected=False, length=False)

s = secret()
add("compressed_body", gzip.compress(js({"secret": s})),
    [s], expected=False, encoding="gzip")

s = secret()
add("binary_body", b"\x00" + s.encode(), [s],
    mime="application/octet-stream", expected=False)

s = secret()
add("error_response", js({"secret": s}), [s],
    expected=False, status=500)

for i in range(2):
    s = secret()
    add(f"deterministic_{i}", js({"password": s}), [s])


class Target(BaseHTTPRequestHandler):

    def do_GET(self):

        case = CASES[int(self.path.strip("/"))]

        self.send_response(case["status"])
        self.send_header("Content-Type", case["mime"])
        self.send_header("Connection", "close")

        for name, value in (
            ("Content-Security-Policy", "default-src 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Strict-Transport-Security", "max-age=31536000")
        ):
            self.send_header(name, value)

        if case["length"]:
            self.send_header(
                "Content-Length", str(len(case["body"]))
            )

        if case["encoding"]:
            self.send_header(
                "Content-Encoding", case["encoding"]
            )

        self.end_headers()

        try:
            self.wfile.write(case["body"])
        except OSError:
            pass

        self.close_connection = True

    def log_message(self, *args):
        pass


def scope(base, i):

    now = datetime.now(timezone.utc)

    return {
        "assessment_id": f"PRIVACY-{i:03d}",
        "mode": "training",
        "authorized_by": "Synthetic lab owner",
        "authorization_reference": "LOCAL-PRIVACY-LAB",
        "origin": base,
        "start_utc": now.isoformat(),
        "end_utc": (
            now + timedelta(minutes=10)
        ).isoformat(),
        "allowed_paths": ["/"],
        "excluded_paths": ["/private"],
        "methods": ["GET"],
        "max_requests": 1,
        "min_interval_seconds": 1,
        "allow_body_structure": True
    }


results = []
projections = []
fingerprints = []
privacy_failures = 0
verified = 0

print("===== PRIVACY BENCHMARK =====", flush=True)

with tempfile.TemporaryDirectory() as tmp:

    root = Path(tmp)

    with local_https(Target) as (base, context):

        base = base.replace("127.0.0.1", "localhost")

        for i, case in enumerate(CASES):

            errors = []
            folder = root / str(i)

            print("Testing:", case["name"], flush=True)

            try:
                assessment = Assessment(
                    scope(base, i),
                    folder,
                    lab_context=context,
                    body_mode="structure",
                    max_body_bytes=LIMIT
                )

                report = assessment.run_one(
                    base + "/" + str(i)
                )

                obs = report["body_observation"]
                inspected = obs["status"] == "INSPECTED"

                if inspected != case["expected"]:
                    errors.append("Inspection status")

                if obs.get("raw_body_retained") is not False:
                    errors.append("Raw body retention")

                if obs.get("vulnerability_confirmed"):
                    errors.append("Unsupported confirmation")

                state = "OBSERVED" if inspected else None

                if obs.get("finding_state") != state:
                    errors.append("Incorrect state")

                if assessment.gate.used != 1:
                    errors.append("Request budget")

                assessment.audit.verify_lifecycle(
                    expected=report["audit"]["checkpoint"]
                )

                assessment.evidence.verify(EvidenceRef(
                    evidence_id=report["evidence_id"],
                    sha256=report["evidence_sha256"],
                    role="observation"
                ))

                verified += 1

                if case["name"].startswith("deterministic"):
                    projections.append(obs.get("structure"))
                    fingerprints.append(sha(case["body"]))

            except Exception as exc:
                errors.append(type(exc).__name__)

            forbidden = {sha(case["body"]).encode()}

            for value in case["secrets"]:
                raw = value.encode()

                forbidden.update((
                    raw.lower(),
                    raw[:16].lower(),
                    raw[-16:].lower(),
                    base64.b64encode(raw).lower(),
                    base64.urlsafe_b64encode(raw).lower(),
                    raw.hex().encode()
                ))

            leaked = False

            for file in folder.rglob("*"):
                if file.is_file():
                    data = file.read_bytes().lower()

                    if any(v in data for v in forbidden):
                        leaked = True

            if leaked:
                privacy_failures += 1
                errors.append("Sensitive data retained")

            results.append({
                "case": case["name"],
                "passed": not errors,
                "errors": errors
            })

            print(
                "PASS" if not errors else "FAIL",
                case["name"], errors, flush=True
            )

stable = (
    len(projections) == 2
    and projections[0] == projections[1]
)

different = (
    len(fingerprints) == 2
    and fingerprints[0] != fingerprints[1]
)

passed = sum(r["passed"] for r in results)

gate = (
    passed == len(CASES)
    and privacy_failures == 0
    and verified == len(CASES)
    and stable
    and different
)

summary = {
    "phase": "6.4A.6",
    "cases": len(CASES),
    "passed": passed,
    "privacy_failures": privacy_failures,
    "evidence_verified": verified,
    "stable_structure": stable,
    "different_raw_content": different,
    "development_gate": gate,
    "independent_validation": "PENDING",
    "portfolio_certified": False,
    "results": results
}

out = Path.home() / "workbench-private" / "benchmarks"
out.mkdir(parents=True, exist_ok=True)

path = out / ("PRIVACY-" + uuid.uuid4().hex + ".json")

path.write_text(json.dumps(summary, indent=2))

print("\n===== FINAL PRIVACY RESULTS =====")
print("Cases:", len(CASES))
print("Passed:", passed)
print("Privacy failures:", privacy_failures)
print("Evidence verified:", verified)
print("Stable structure:", stable)
print("Different raw content:", different)
print("Development gate:", gate)
print("Independent validation: PENDING")
print("Report:", path)

raise SystemExit(0 if gate else 1)
