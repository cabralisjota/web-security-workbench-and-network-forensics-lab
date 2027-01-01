"""Actual HTTPS header detection benchmark.

Localhost-only development benchmark.
No externally hosted applications contacted.
"""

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

from benchmarks.accuracy import evaluate, fingerprint


HEADERS = {
    "Content-Security-Policy": [
        "default-src 'none'",
        "default-src 'self'",
        "default-src 'self'; object-src 'none'",
        "frame-ancestors 'none'"
    ],

    "X-Content-Type-Options": [
        "nosniff",
        "NoSniff",
        "nosniff ",
        ""
    ],

    "X-Frame-Options": [
        "DENY",
        "SAMEORIGIN",
        "deny",
        ""
    ],

    "Referrer-Policy": [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin"
    ],

    "Strict-Transport-Security": [
        "max-age=31536000",
        "max-age=86400",
        "max-age=0",
        "max-age=31536000; includeSubDomains"
    ]
}

METHOD = "HTTP response header inspection"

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
    / ("HEADER-PRESENCE-" + STAMP)
)

OUTPUT.mkdir(
    parents=True,
    exist_ok=False,
    mode=0o700
)

CASES = []
RESPONSES = {}

SOURCES = [
    "core/assessment.py",
    "core/dual_stack.py",
    "core/scope.py",
    "core/audit.py",
    "core/evidence.py",
    "core/findings.py",
    "benchmarks/accuracy.py",
    "benchmarks/header_presence_lab.py"
]


def source_fingerprints():

    return {

        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()

        for name in SOURCES
    }


def save_json(name, content):

    with (OUTPUT / name).open("x") as file:

        json.dump(
            content,
            file,
            indent=2,
            allow_nan=False
        )


DETECTOR_SOURCE = source_fingerprints()

# ==========================================
# 1. CREATE GROUND-TRUTH RESPONSE PAIRS
# ==========================================

for number, (header, values) in enumerate(
    HEADERS.items()
):

    class_id = (
        "missing_"
        + header.lower().replace("-", "_")
    )

    for variation in range(20):

        pair_id = (
            f"header-{number}-pair-{variation}"
        )

        name_variants = [
            header,
            header.lower(),
            header.upper(),
            header.swapcase(),
            header.title()
        ]

        actual_name = name_variants[
            variation % 5
        ]

        actual_value = values[
            variation // 5
        ]

        for absent in (True, False):

            case_id = (
                f"{pair_id}-"
                + ("absent" if absent else "present")
            )

            response_headers = [
                (other, choices[0])
                for other, choices in HEADERS.items()
                if other != header
            ]

            # A similar name must not satisfy
            # the actual header-presence rule.

            response_headers.append((
                "X-Lab-" + header,
                actual_value
            ))

            response_headers.append((
                "X-Lab-Variation",
                str(variation)
            ))

            if header == "Content-Security-Policy":

                response_headers.append((
                    "Content-Security-Policy-Report-Only",
                    "default-src 'none'"
                ))

            if not absent:

                response_headers.append((
                    actual_name,
                    actual_value
                ))

            RESPONSES["/" + case_id] = (
                response_headers
            )

            CASES.append({
                "case_id": case_id,
                "module": "https_assessment",

                "vulnerability_class":
                    class_id,

                "condition_id":
                    header,

                "vulnerable": absent,
                "automatable": True,

                "expected_state": (
                    "OBSERVED"
                    if absent
                    else "NO_FINDING"
                ),

                "confirmation_method": METHOD,

                "ground_truth_source":
                    "Authored local HTTPS response fixture",

                "case_type": (
                    "vulnerable"
                    if absent
                    else "near_miss"
                ),

                "pair_id": pair_id,
                "target_group": pair_id,
                "split": "development"
            })


DATASET = {
    "schema_version": "1.0",
    "dataset_id": "header-presence-development",
    "dataset_version": "1",
    "cases": CASES
}

# Preserve the authored ground truth before
# executing any detector.

save_json("ground-truth.json", DATASET)
save_json("response-fixtures.json", RESPONSES)
save_json("detector-source.json", DETECTOR_SOURCE)

DATASET_HASH = fingerprint(DATASET)

print("Ground-truth cases:", len(CASES))
print("Near-miss pairs:", len(CASES) // 2)
print("Dataset SHA-256:", DATASET_HASH)


# ==========================================
# 2. REAL LOCAL HTTPS APPLICATION
# ==========================================

SERVER_REQUESTS = Counter()


class HeaderTarget(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path not in RESPONSES:

            self.send_error(404)
            return

        SERVER_REQUESTS[self.path] += 1

        self.send_response(200)

        for name, value in RESPONSES[self.path]:

            self.send_header(name, value)

        self.send_header(
            "Content-Length",
            "0"
        )

        self.end_headers()

    def log_message(self, *args):

        pass


# ==========================================
# 3. EXECUTE THE EXISTING DETECTOR
# ==========================================

PREDICTIONS = {}
EVIDENCE_INDEX = []

UNEXPECTED_FINDINGS = []

with local_https(HeaderTarget) as (
    base,
    context
):

    base = base.replace(
        "127.0.0.1",
        "localhost"
    )

    for number, case in enumerate(CASES, 1):

        cid = case["case_id"]

        target_path = "/" + cid

        now = datetime.now(timezone.utc)

        scope = {
            "assessment_id": f"HEADER-LAB-{number}",
            "mode": "training",
            "authorized_by": "Local lab operator",

            "authorization_reference":
                "Header presence development benchmark",

            "origin": base,

            "start_utc": (
                now - timedelta(seconds=10)
            ).isoformat(),

            "end_utc": (
                now + timedelta(minutes=2)
            ).isoformat(),

            "allowed_paths": [target_path],
            "excluded_paths": [],
            "methods": ["GET"],
            "max_requests": 1,
            "min_interval_seconds": 1
        }

        assessment = Assessment(
            scope,
            OUTPUT / "runs" / cid,
            context
        )

        report = assessment.run_one(
            base + target_path
        )

        if report["response_status"] != 200:

            raise RuntimeError(
                "Unexpected HTTP response"
            )

        assessment.audit.verify_lifecycle(
            expected=report["audit"]["checkpoint"]
        )

        ref = EvidenceRef(
            evidence_id=report["evidence_id"],
            sha256=report["evidence_sha256"],
            role="observation"
        )

        assessment.evidence.verify(ref)

        folder, payload, manifest = (
            assessment.evidence.paths(
                ref.evidence_id
            )
        )

        observation = json.loads(
            payload.read_text()
        )

        target_header = case["condition_id"]

        observed_headers = observation[
            "header_presence"
        ]

        if target_header not in observed_headers:

            raise RuntimeError(
                "Detector omitted expected header observation"
            )

        matches = []

        for finding in report["findings"]:

            if finding["title"] == (
                target_header + " absent"
            ):

                matches.append(finding)

            else:

                UNEXPECTED_FINDINGS.append({
                    "case_id": cid,
                    "title": finding["title"]
                })

        if len(matches) > 1:

            raise RuntimeError(
                "Duplicate finding for single condition"
            )

        if matches:

            finding = matches[0]

            prediction = {
                "state": finding["state"],

                "vulnerability_class": (
                    case["vulnerability_class"]
                    if finding["finding_class"]
                    == "missing_header"
                    else finding["finding_class"]
                ),

                "condition_id":
                    target_header,

                "confirmation_method":
                    finding.get("method"),

                "evidence_sha256":
                    ref.sha256
            }

        elif observed_headers[target_header] is True:

            prediction = {
                "state": "NO_FINDING",
                "confirmation_method": METHOD,
                "evidence_sha256": ref.sha256
            }

        elif observed_headers[target_header] is False:

            # Absence was observed but the
            # detector did not emit a finding.

            prediction = {
                "state": "NO_FINDING",
                "confirmation_method": METHOD,
                "evidence_sha256": ref.sha256
            }

        else:

            prediction = {
                "state": "NEEDS_MANUAL",
                "confirmation_method": METHOD,
                "evidence_sha256": ref.sha256
            }

        PREDICTIONS[cid] = prediction

        EVIDENCE_INDEX.append({
            "case_id": cid,

            "evidence_id":
                ref.evidence_id,

            "evidence_sha256":
                ref.sha256,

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
# 4. INTEGRITY AND BENCHMARK EVALUATION
# ==========================================

assert fingerprint(DATASET) == DATASET_HASH

assert source_fingerprints() == DETECTOR_SOURCE

assert sum(SERVER_REQUESTS.values()) == len(CASES)

assert all(
    count == 1
    for count in SERVER_REQUESTS.values()
)

assert len(PREDICTIONS) == len(CASES)

RESULT = evaluate(
    DATASET,
    PREDICTIONS
)

RESULT["evaluation_tier"] = (
    "DEVELOPMENT_LIVE_LOCALHOST"
)

RESULT["evidence_artifacts_verified"] = True
RESULT["independence_verified"] = False
RESULT["portfolio_certified"] = False

RESULT["unexpected_findings"] = (
    UNEXPECTED_FINDINGS
)

RESULT["development_gate_passed"] = (
    RESULT["numerical_thresholds_passed"]
    and not UNEXPECTED_FINDINGS
)

save_json("predictions.json", PREDICTIONS)
save_json("evidence-index.json", EVIDENCE_INDEX)
save_json("benchmark-report.json", RESULT)

print("\n===== PER-CLASS DETECTION RESULTS =====")

for name, metrics in RESULT["per_class"].items():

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
        "fpr_covered",
        "coverage",
        "paired_accuracy",
        "youden"
    ):

        value = metrics[key]

        if isinstance(value, float):

            value = f"{value:.4f}"

        print(f"  {key}: {value}")

    print(
        "  Acceptance:",
        metrics["acceptance"]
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
    "near_miss_fpr",
    "majority_baseline_accuracy"
):

    print(f"{key}: {RESULT['pooled'][key]}")

print("Macro F1:", RESULT["macro_f1"])

print(
    "Local HTTPS requests:",
    sum(SERVER_REQUESTS.values())
)

print(
    "Unexpected findings:",
    len(UNEXPECTED_FINDINGS)
)

print("Source fingerprints: PASS")
print("Dataset fingerprint: PASS")
print("Evidence fingerprints: PASS")
print("Audit checkpoints: PASS")
print("External HTTP requests: 0")

print(
    "Development metric gate:",
    RESULT["development_gate_passed"]
)

print("Independent validation: PENDING")
print("Portfolio certified: False")

print("Evidence directory:", OUTPUT)

print("HEADER PRESENCE BENCHMARK COMPLETE")

