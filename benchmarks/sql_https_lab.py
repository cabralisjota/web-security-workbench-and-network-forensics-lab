import json
import hashlib
import tempfile
import shutil

from pathlib import Path
from http.server import BaseHTTPRequestHandler

from core.assessment import Assessment
from core.evidence import EvidenceRef
from labs.tls_support import local_https
from test_sql_error_integration import scope
from benchmarks.sql_error_lab import SAMPLES, fixture

CANARY = "fictional-https-cookie-829173"

CASES = []

for family, samples in SAMPLES.items():

    for sample in samples:

        for positive in (True, False):

            for mime, status, body in fixture(
                sample, positive
            ):

                CASES.append({
                    "family": family,
                    "positive": positive,
                    "mime": mime,
                    "status": status,
                    "body": body,
                    "sample": sample
                })


def sha(data):
    return hashlib.sha256(data).hexdigest()


SOURCES = [
    "core/sql_error_indicator.py",
    "core/body_inspection.py",
    "core/assessment.py",
    "benchmarks/sql_error_lab.py",
    "benchmarks/sql_https_lab.py"
]


def fingerprints():

    return {
        name: sha(Path(name).read_bytes())
        for name in SOURCES
    }


class Target(BaseHTTPRequestHandler):

    requests = 0

    def do_GET(self):

        Target.requests += 1

        case = CASES[int(self.path.strip("/"))]
        body = case["body"].encode()

        self.send_response(case["status"])
        self.send_header("Content-Type", case["mime"])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")

        self.send_header(
            "Set-Cookie", "session=" + CANARY
        )

        for name, value in (
            ("Content-Security-Policy", "default-src 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Strict-Transport-Security", "max-age=31536000")
        ):
            self.send_header(name, value)

        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


results = []
privacy_failures = 0
evidence_verified = 0
audit_verified = 0
request_count = 0

source_before = fingerprints()

dataset_hash = sha(
    json.dumps(
        CASES, sort_keys=True
    ).encode()
)

private = (
    Path.home()
    / "workbench-private"
    / "benchmarks"
)

private.mkdir(parents=True, exist_ok=True)

print("===== SQL END-TO-END HTTPS BENCHMARK =====")
print("Cases:", len(CASES))

with tempfile.TemporaryDirectory(dir=private) as tmp:

    root = Path(tmp)

    with local_https(Target) as (base, context):

        base = base.replace("127.0.0.1", "localhost")

        for i, case in enumerate(CASES):

            doc = scope(base)
            doc["assessment_id"] = f"SQL-HTTPS-{i:03d}"

            a = Assessment(
                doc,
                root / f"case-{i:03d}",
                lab_context=context,
                body_mode="sql_error"
            )

            report = a.run_one(
                base + "/" + str(i)
            )

            request_count += a.gate.used

            obs = report["body_observation"]

            state = obs["detector_state"]
            families = obs.get("families", [])

            expected = (
                "INDICATOR" if case["positive"]
                else "NO_FINDING"
            )

            correct = (
                state == expected
                and (
                    families == [case["family"]]
                    if case["positive"]
                    else not families
                )
            )

            a.audit.verify_lifecycle(
                expected=report["audit"]["checkpoint"]
            )

            audit_verified += 1

            ref = EvidenceRef(
                evidence_id=report["evidence_id"],
                sha256=report["evidence_sha256"],
                role="observation"
            )

            a.evidence.verify(ref)

            evidence_verified += 1

            sql_findings = [
                f for f in report["findings"]
                if f["finding_class"] == "sql_error_disclosure"
            ]

            finding_ok = (
                len(sql_findings)
                == int(state == "INDICATOR")
                and all(
                    f["state"] == "INDICATOR"
                    and f["request_number"]
                    == report["request_number"]
                    and any(
                        r["evidence_id"] == ref.evidence_id
                        and r["sha256"] == ref.sha256
                        for r in f["evidence"]
                    )
                    for f in sql_findings
                )
            )

            raw = case["body"].encode()

            forbidden = [
                CANARY.encode(),
                raw,
                sha(raw).encode(),
                json.dumps(case["body"])[1:-1].encode()
            ]

            if case["sample"] in case["body"]:
                forbidden.append(case["sample"].encode())

            leaked = any(
                value.lower() in file.read_bytes().lower()
                for file in a.output.rglob("*")
                if file.is_file()
                for value in forbidden
            )

            if leaked or obs.get("raw_body_retained"):
                privacy_failures += 1

            results.append({
                "case": i,
                "family": case["family"],
                "positive": case["positive"],
                "expected_state": expected,
                "actual_state": state,
                "actual_families": families,
                "correct": correct,
                "finding_ok": finding_ok,
                "confirmed": (
                    obs.get("vulnerability_confirmed", False)
                    or any(
                        f["state"] == "CONFIRMED"
                        for f in report["findings"]
                    )
                ),
                "evidence_sha256": ref.sha256,
                "audit_head": report["audit"]["checkpoint"]["head"]
            })

            if (i + 1) % 20 == 0:
                print("Completed:", i + 1, "/", len(CASES))

    metrics = {}

    for family in SAMPLES:

        rows = [
            r for r in results if r["family"] == family
        ]

        tp = sum(
            r["positive"] and r["correct"]
            for r in rows
        )

        fn = sum(
            r["positive"] and not r["correct"]
            for r in rows
        )

        tn = sum(
            not r["positive"]
            and r["actual_state"] == "NO_FINDING"
            for r in rows
        )

        fp = sum(
            not r["positive"]
            and r["actual_state"] == "INDICATOR"
            for r in rows
        )

        coverage = sum(
            r["actual_state"] in (
                "INDICATOR", "NO_FINDING"
            )
            for r in rows
        ) / len(rows)

        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        fpr = fp / sum(not r["positive"] for r in rows)

        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall else 0
        )

        cross_rows = [
            r for r in results
            if r["positive"] and r["family"] != family
        ]

        cross_fp = sum(
            r["actual_state"] == "INDICATOR"
            and family in r["actual_families"]
            for r in cross_rows
        )

        cross_fpr = cross_fp / len(cross_rows)

        metrics[family] = {
            "cases": len(rows),
            "tp": tp, "tn": tn,
            "fp": fp, "fn": fn,
            "precision": precision,
            "recall": recall,
            "fpr": fpr,
            "f1": f1,
            "coverage": coverage,
            "cross_class_fpr": cross_fpr
        }

        print(family, metrics[family])

    state_accuracy = sum(
        r["actual_state"] == r["expected_state"]
        for r in results
    ) / len(results)

    correct_cases = sum(r["correct"] for r in results)

    macro_f1 = sum(
        m["f1"] for m in metrics.values()
    ) / len(metrics)

    confirmations = sum(
        r["confirmed"] for r in results
    )

    source_intact = source_before == fingerprints()

    gate = (
        all(
            m["precision"] >= .95
            and m["recall"] >= .95
            and m["fpr"] <= .05
            and m["coverage"] >= .95
            and m["cross_class_fpr"] <= .05
            for m in metrics.values()
        )
        and macro_f1 >= .95
        and state_accuracy >= .95
        and privacy_failures == 0
        and confirmations == 0
        and all(r["finding_ok"] for r in results)
        and source_intact
        and evidence_verified == len(CASES)
        and audit_verified == len(CASES)
        and request_count == len(CASES)
        and Target.requests == len(CASES)
    )

    summary = {
        "phase": "6.4B.3",
        "cases": len(CASES),
        "correct_cases": correct_cases,
        "classes": metrics,
        "state_accuracy": state_accuracy,
        "macro_f1": macro_f1,
        "privacy_failures": privacy_failures,
        "unsupported_confirmations": confirmations,
        "evidence_verified": evidence_verified,
        "audit_verified": audit_verified,
        "https_requests": request_count,
        "server_requests": Target.requests,
        "external_requests": 0,
        "source_integrity": source_intact,
        "source_fingerprints": source_before,
        "dataset_sha256": dataset_hash,
        "development_gate": gate,
        "independent_validation": "PENDING",
        "external_website_validation": "PENDING",
        "portfolio_certified": False,
        "results": results
    }

    out = Path(tempfile.mkdtemp(
        prefix="SQL-HTTPS-", dir=private
    ))

    if gate:
        shutil.copytree(root, out / "assessments")

    (out / "summary.json").write_text(
        json.dumps(summary, indent=2)
    )

print("\n===== FINAL HTTPS RESULTS =====")
print("Correct cases:", correct_cases, "/", len(CASES))
print("State accuracy:", state_accuracy)
print("Macro F1:", macro_f1)
print("Privacy failures:", privacy_failures)
print("Unsupported confirmations:", confirmations)
print("Evidence verified:", evidence_verified)
print("Audit verified:", audit_verified)
print("HTTPS requests:", request_count)
print("Server requests:", Target.requests)
print("Source integrity:", source_intact)
print("Development gate:", gate)
print("Independent validation: PENDING")
print("Results:", out)

raise SystemExit(0 if gate else 1)
