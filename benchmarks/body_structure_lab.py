"""Real localhost HTTPS body-structure benchmark."""

import hashlib
import json
import uuid

from collections import Counter
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from labs.tls_support import local_https
from core.assessment import Assessment
from core.findings import EvidenceRef

from benchmarks.accuracy import (
    evaluate,
    fingerprint
)

ROOT = Path(__file__).resolve().parents[1]

STAMP = (
    datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )
    + "-"
    + uuid.uuid4().hex[:8]
)

OUTPUT = (
    Path.home()
    / "workbench-private"
    / "benchmarks"
    / ("BODY-STRUCTURE-" + STAMP)
)

OUTPUT.mkdir(
    parents=True,
    exist_ok=False,
    mode=0o700
)

METHOD = "HTTP response structure inspection"

CLASSES = {
    "html_form": "forms",
    "password_input": "password_inputs",
    "script_reference": "script_references",
    "csp_meta": "csp_meta_elements",
    "json_array": "arrays"
}

CASES = []
RESPONSES = {}

REQUESTS = Counter()

SOURCES = [
    "core/assessment.py",
    "core/body_inspection.py",
    "core/dual_stack.py",
    "core/scope.py",
    "core/audit.py",
    "core/evidence.py",
    "core/findings.py",
    "benchmarks/accuracy.py",
    "benchmarks/body_structure_lab.py"
]


def source_hashes():

    return {
        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()
        for name in SOURCES
    }


def save_json(name, value):

    with (OUTPUT / name).open("x") as file:

        json.dump(
            value,
            file,
            indent=2,
            allow_nan=False
        )


SOURCE_BASELINE = source_hashes()


# ==========================================
# 1. AUTHORED STRUCTURAL FIXTURES
# ==========================================

def fixture(
    class_id,
    positive,
    variant,
    secret
):

    if class_id == "json_array":

        if positive:

            value = {
                "records": [
                    {
                        "token": secret,
                        "number": variant
                    }
                ]
            }

        else:

            candidates = [
                {"records": {"token": secret}},
                {"records": "[fictional-array]"},
                {"records": {"0": secret}},
                {"records": secret}
            ]

            value = candidates[variant % 4]

        return (
            "application/json",
            json.dumps(value)
        )

    if class_id == "html_form":

        real = (
            '<form method="post">'
            f'<input value="{secret}">'
            '</form>'
        )

        decoys = [
            '<!-- <form></form> -->',
            '&lt;form&gt;&lt;/form&gt;',
            '<textarea><form></form></textarea>',
            '<div data-element="form"></div>'
        ]

    elif class_id == "password_input":

        real = (
            '<input type="password" '
            f'value="{secret}">'
        )

        decoys = [
            '<input type="text" name="password">',
            '<input type="hidden" name="password">',
            '<!-- <input type="password"> -->',
            '<input name="password_hint">'
        ]

    elif class_id == "script_reference":

        real = (
            f'<script src="/{secret}.js">'
            '</script>'
        )

        decoys = [
            '<script data-src="/example.js"></script>',
            '<!-- <script src="/example.js"></script> -->',
            '<script>const s = "src";</script>',
            '<a href="/example.js">Script</a>'
        ]

    elif class_id == "csp_meta":

        real = (
            '<meta '
            'http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'">'
        )

        decoys = [
            '<meta name="Content-Security-Policy">',
            '<meta http-equiv="Content-Security-Policy-Report-Only">',
            '<!-- <meta http-equiv="Content-Security-Policy"> -->',
            '<div data-policy="Content-Security-Policy"></div>'
        ]

    else:

        raise ValueError("Unknown fixture class")

    selected = (
        real
        if positive
        else decoys[variant % 4]
    )

    body = (
        '<!doctype html><html><body>'
        f'<div data-fixture="{variant}">'
        f'<span>{secret}</span>'
        f'{selected}'
        '</div></body></html>'
    )

    return "text/html", body


for class_id, field in CLASSES.items():

    for variant in range(20):

        pair_id = f"{class_id}-{variant}"

        for positive in (True, False):

            cid = (
                pair_id
                + (
                    "-positive"
                    if positive
                    else "-negative"
                )
            )

            secret = (
                "fictional-private-value-"
                + uuid.uuid4().hex
            )

            content_type, body = fixture(
                class_id,
                positive,
                variant,
                secret
            )

            RESPONSES["/" + cid] = {
                "content_type": content_type,
                "body": body,
                "secret": secret
            }

            CASES.append({
                "case_id": cid,
                "module": "body_structure",
                "vulnerability_class": class_id,
                "condition_id": field,

                # The benchmark's existing field
                # denotes presence of the specific
                # condition, not exploitability.

                "vulnerable": positive,
                "automatable": True,

                "expected_state": (
                    "OBSERVED"
                    if positive
                    else "NO_FINDING"
                ),

                "confirmation_method": METHOD,

                "ground_truth_source":
                    "Developer-authored structural fixture",

                "case_type": (
                    "vulnerable"
                    if positive
                    else "near_miss"
                ),

                "pair_id": pair_id,
                "target_group": pair_id,
                "split": "development",

                "expected_count": (
                    1 if positive else 0
                )
            })


DATASET = {
    "schema_version": "1.0",
    "dataset_id": "body-structure-development",
    "dataset_version": "1",
    "cases": CASES
}

DATASET_HASH = fingerprint(DATASET)

save_json("ground-truth.json", DATASET)
save_json("synthetic-fixtures.json", RESPONSES)
save_json("detector-source.json", SOURCE_BASELINE)

print("Ground-truth cases:", len(CASES))
print("Dataset SHA-256:", DATASET_HASH)


# ==========================================
# 2. REAL LOCAL HTTPS SERVER
# ==========================================

class BodyTarget(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path not in RESPONSES:

            self.send_error(404)
            return

        REQUESTS[self.path] += 1

        fixture = RESPONSES[self.path]

        body = fixture["body"].encode()

        self.send_response(200)

        self.send_header(
            "Content-Type",
            fixture["content_type"]
            + "; charset=utf-8"
        )

        self.send_header(
            "Content-Length",
            str(len(body))
        )

        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'"
        )

        self.send_header(
            "X-Content-Type-Options",
            "nosniff"
        )

        self.send_header(
            "X-Frame-Options",
            "DENY"
        )

        self.send_header(
            "Referrer-Policy",
            "no-referrer"
        )

        self.send_header(
            "Strict-Transport-Security",
            "max-age=31536000"
        )

        self.end_headers()

        self.wfile.write(body)

    def log_message(self, *args):

        pass


# ==========================================
# 3. ACTUAL DETECTOR EXECUTION
# ==========================================

PREDICTIONS = {}
EVIDENCE_INDEX = []

COUNT_ERRORS = []
PRIVACY_FAILURES = []
UNSUPPORTED_CONFIRMATIONS = []
UNEXPECTED_HEADER_FINDINGS = []

with local_https(BodyTarget) as (
    base,
    context
):

    base = base.replace(
        "127.0.0.1",
        "localhost"
    )

    for number, case in enumerate(CASES, 1):

        cid = case["case_id"]

        path = "/" + cid

        now = datetime.now(timezone.utc)

        scope = {
            "assessment_id": f"BODY-LAB-{number}",
            "mode": "training",
            "authorized_by": "Local lab operator",

            "authorization_reference":
                "Body structure development benchmark",

            "allow_body_structure": True,
            "origin": base,

            "start_utc": (
                now - timedelta(seconds=10)
            ).isoformat(),

            "end_utc": (
                now + timedelta(minutes=2)
            ).isoformat(),

            "allowed_paths": [path],
            "excluded_paths": [],
            "methods": ["GET"],
            "max_requests": 1,
            "min_interval_seconds": 1
        }

        assessment = Assessment(
            scope,
            OUTPUT / "runs" / cid,
            context,
            body_mode="structure"
        )

        report = assessment.run_one(
            base + path
        )

        assert report["response_status"] == 200
        assert assessment.gate.used == 1

        assessment.audit.verify_lifecycle(
            expected=report["audit"]["checkpoint"]
        )

        ref = EvidenceRef(
            evidence_id=report["evidence_id"],
            sha256=report["evidence_sha256"],
            role="observation"
        )

        assessment.evidence.verify(ref)

        _, payload, _ = assessment.evidence.paths(
            ref.evidence_id
        )

        evidence = json.loads(
            payload.read_text()
        )

        observation = report["body_observation"]

        assert (
            evidence["body_observation"]
            == observation
        )

        if observation.get(
            "vulnerability_confirmed"
        ) is not False:

            UNSUPPORTED_CONFIRMATIONS.append(cid)

        if observation.get(
            "finding_state"
        ) == "CONFIRMED":

            UNSUPPORTED_CONFIRMATIONS.append(cid)

        if report["findings"]:

            UNEXPECTED_HEADER_FINDINGS.append(cid)

        field = case["condition_id"]

        count = observation.get(
            "structure", {}
        ).get(field)

        if count != case["expected_count"]:

            COUNT_ERRORS.append({
                "case_id": cid,
                "expected": case["expected_count"],
                "actual": count
            })

        if (
            observation["status"] != "INSPECTED"
            or observation.get("finding_state")
            != "OBSERVED"
            or type(count) is not int
            or count < 0
        ):

            state = "NEEDS_MANUAL"

        elif count > 0:

            state = "OBSERVED"

        else:

            state = "NO_FINDING"

        PREDICTIONS[cid] = {
            "state": state,

            "vulnerability_class":
                case["vulnerability_class"],

            "condition_id": field,

            "confirmation_method": METHOD,

            "evidence_sha256": ref.sha256
        }

        secret = RESPONSES[path][
            "secret"
        ].encode()

        for file in assessment.output.rglob("*"):

            if file.is_file():

                if secret in file.read_bytes():

                    PRIVACY_FAILURES.append({
                        "case_id": cid,
                        "artifact": file.name
                    })

        EVIDENCE_INDEX.append({
            "case_id": cid,
            "evidence_id": ref.evidence_id,
            "evidence_sha256": ref.sha256,

            "audit_checkpoint":
                report["audit"]["checkpoint"]
        })

        if number % 20 == 0:

            print(
                f"Completed {number}/{len(CASES)} "
                "HTTPS assessments",
                flush=True
            )


# ==========================================
# 4. INTEGRITY AND ACCURACY RESULTS
# ==========================================

assert fingerprint(DATASET) == DATASET_HASH

assert source_hashes() == SOURCE_BASELINE

assert sum(REQUESTS.values()) == len(CASES)

assert all(
    count == 1
    for count in REQUESTS.values()
)

assert len(PREDICTIONS) == len(CASES)

RESULT = evaluate(
    DATASET,
    PREDICTIONS
)

RESULT.update({
    "evaluation_tier":
        "DEVELOPMENT_LIVE_LOCALHOST",

    "measurement":
        "Structural condition detection; not vulnerability detection",

    "exact_count_errors":
        COUNT_ERRORS,

    "privacy_failures":
        PRIVACY_FAILURES,

    "unsupported_body_confirmations":
        UNSUPPORTED_CONFIRMATIONS,

    "unexpected_header_findings":
        UNEXPECTED_HEADER_FINDINGS,

    "evidence_artifacts_verified":
        True,

    "independence_verified":
        False,

    "portfolio_certified":
        False
})

RESULT["development_gate_passed"] = (
    RESULT["numerical_thresholds_passed"]
    and not COUNT_ERRORS
    and not PRIVACY_FAILURES
    and not UNSUPPORTED_CONFIRMATIONS
    and not UNEXPECTED_HEADER_FINDINGS
)

save_json("predictions.json", PREDICTIONS)
save_json("evidence-index.json", EVIDENCE_INDEX)
save_json("benchmark-report.json", RESULT)

print("\n===== PER-CLASS RESULTS =====")

for name, m in RESULT["per_class"].items():

    print("\nClass:", name)

    for key in (
        "cases",
        "tp",
        "tn",
        "fp",
        "fn",
        "precision",
        "recall",
        "f1",
        "coverage",
        "paired_accuracy"
    ):

        print(f"  {key}: {m[key]}")

    print(
        "  Acceptance:",
        m["acceptance"]
    )

print("\n===== POOLED RESULTS =====")

for key in (
    "cases",
    "tp",
    "tn",
    "fp",
    "fn",
    "accuracy",
    "precision",
    "recall",
    "f1",
    "coverage",
    "paired_accuracy",
    "near_miss_fpr"
):

    print(f"{key}: {RESULT['pooled'][key]}")

print("Macro F1:", RESULT["macro_f1"])

print(
    "Structural count errors:",
    len(COUNT_ERRORS)
)

print(
    "Privacy failures:",
    len(PRIVACY_FAILURES)
)

print(
    "Unsupported body confirmations:",
    len(UNSUPPORTED_CONFIRMATIONS)
)

print(
    "Unexpected header findings:",
    len(UNEXPECTED_HEADER_FINDINGS)
)

print("HTTPS requests:", sum(REQUESTS.values()))
print("External requests: 0")
print("Evidence verification: PASS")
print("Audit checkpoint verification: PASS")

print(
    "Development metric gate:",
    RESULT["development_gate_passed"]
)

print("Independent validation: PENDING")
print("Portfolio certified: False")
print("Evidence:", OUTPUT)

print("BODY STRUCTURE BENCHMARK COMPLETE")

if not RESULT["development_gate_passed"]:

    raise SystemExit(
        "Development benchmark acceptance failed"
    )

