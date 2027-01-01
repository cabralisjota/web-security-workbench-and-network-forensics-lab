import json
import hashlib
import sys

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

WORK = ROOT / "validation/sqli_batch01"

from core.sqli.triage_policy import triage

def canonical(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def sha(data):

    return hashlib.sha256(data).hexdigest()


def divide(a, b):

    return round(a / b, 4) if b else None


print("\nSQLI PACKET 6A")
print("REPORTING MODULE REGRESSION")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

for relative, metadata in freeze["files"].items():

    path = ROOT / relative

    assert sha(path.read_bytes()) == metadata["sha256"], (
        f"Frozen source changed: {relative}"
    )

print("Frozen baseline unchanged")

tests = [
    ("INDICATOR", "ANALYST_REVIEW", True),
    ("NEEDS_MANUAL", "MANUAL_ASSESSMENT", True),
    ("NO_FINDING", "NO_RECOGNIZED_INDICATOR", False),
    ("CONFIRMED", "INTEGRITY_REVIEW", True),
    ("EXCEPTION", "INTEGRITY_REVIEW", True),
    ("UNKNOWN", "INTEGRITY_REVIEW", True),
    (None, "INTEGRITY_REVIEW", True),
]

passed = 0

for state, expected, review in tests:

    result = triage(state)

    assert result["disposition"] == expected

    assert result["requires_review"] == review

    assert result["vulnerability_confirmed"] is None

    assert result["safety_established"] is None

    assert result["analyst_reviewed"] is False

    assert result["detector_state"] == state

    passed += 1

    print("PASS", state)

predictions = json.loads(
    (WORK / "predictions.json").read_text()
)

metrics = json.loads(
    (WORK / "supplementary_metrics.json").read_text()
)

previous = json.loads(
    (WORK / "triage_policy_results.json")
    .read_text()
)

assert sha(
    canonical(predictions["results"])
) == predictions["prediction_sha256"]

assert (
    previous["prediction_sha256"]
    == predictions["prediction_sha256"]
    == metrics["prediction_sha256"]
)

labels = {
    row["case_id"]: row
    for row in metrics["results"]["exploratory"]["details"]
}

positive_ids = {
    cid for cid, row in labels.items()
    if row["ground_truth"]
}

supported_ids = {
    cid for cid in positive_ids
    if labels[cid]["evidence_assessment"]
    == "supports_vulnerability"
}

output_modes = {}

regression_passes = 0

for mode in ("strict", "exploratory"):

    records = []

    previous_records = {
        row["case_id"]: row
        for row in previous["modes"][mode]["records"]
    }

    for prediction in predictions["results"]:

        if prediction["mode"] != mode:

            continue

        if prediction["observation"] != "test":

            continue

        case_id = prediction["case_id"]

        record = triage(
            prediction["state"],
            prediction.get("result", {}).get("reason")
        )

        record["case_id"] = case_id

        old = previous_records[case_id]

        assert (
            record["detector_state"]
            == old["detector_state"]
        )

        assert (
            record["disposition"]
            == old["disposition"]
        )

        regression_passes += 1

        records.append(record)

    queue = [
        row for row in records
        if row["requires_review"]
    ]

    queue_ids = {
        row["case_id"] for row in queue
    }

    category_counts = Counter(
        row["disposition"] for row in records
    )

    queue_evidence = Counter(
        labels[cid]["evidence_assessment"]
        for cid in queue_ids
    )

    summary = {
        "cases": len(records),

        "dispositions": dict(category_counts),

        "queue_size": len(queue),

        "queued_labelled_positives":
            len(queue_ids & positive_ids),

        "unqueued_labelled_positives":
            len(positive_ids - queue_ids),

        "unqueued_supported_positives":
            len(supported_ids - queue_ids),

        "positive_queue_reach_all": divide(
            len(queue_ids & positive_ids),
            len(positive_ids)
        ),

        "positive_queue_reach_supported": divide(
            len(queue_ids & supported_ids),
            len(supported_ids)
        ),

        "queued_by_evidence_assessment":
            dict(queue_evidence),

        "records": records,
    }

    output_modes[mode] = summary

    print("\n" + mode.upper())
    print("-" * 45)

    for key, value in summary.items():

        if key != "records":

            print(key, ":", value)

report = {
    "packet": "6A",
    "policy_version": "1.0",
    "policy_unit_tests": passed,
    "replay_regression_tests": regression_passes,
    "baseline_id": freeze["baseline_id"],
    "prediction_sha256":
        predictions["prediction_sha256"],
    "policy_sha256": sha(
        (ROOT / "core/sqli/triage_policy.py")
        .read_bytes()
    ),
    "detector_modified": False,
    "external_requests": 0,
    "independently_validated": False,
    "modes": output_modes,
}

output = WORK / "reporting_regression.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Policy unit tests:", passed, "/", len(tests))
print("Replay regression tests:", regression_passes, "/ 120")
print("Analyst fields: TRI-STATE")
print("Frozen detector modified: NO")
print("External requests: 0")
print("Reporting regression: COMPLETE")
print("Independent validation: PENDING")
print("Results:", output.relative_to(ROOT))

