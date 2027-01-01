import json
import hashlib

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "validation/sqli_batch01"

def canonical(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def sha(data):

    return hashlib.sha256(data).hexdigest()


print("\nSQLI PACKET 5F")
print("CORRECTIVE TRIAGE DESIGN")
print("=" * 45)

predictions = json.loads(
    (WORK / "predictions.json").read_text()
)

metrics = json.loads(
    (WORK / "supplementary_metrics.json").read_text()
)

assert sha(
    canonical(predictions["results"])
) == predictions["prediction_sha256"]

assert (
    metrics["prediction_sha256"]
    == predictions["prediction_sha256"]
)

print("Prediction integrity: PASS")

labels = {
    row["case_id"]: row
    for row in metrics["results"]["exploratory"]["details"]
}


def disposition(state):

    if state == "INDICATOR":

        return "ANALYST_REVIEW"

    if state == "NEEDS_MANUAL":

        return "MANUAL_ASSESSMENT"

    if state == "NO_FINDING":

        return "NO_RECOGNIZED_INDICATOR"

    return "INTEGRITY_REVIEW"


output_modes = {}

for mode in ("strict", "exploratory"):

    records = []

    for prediction in predictions["results"]:

        if prediction["mode"] != mode:

            continue

        if prediction["observation"] != "test":

            continue

        state = prediction["state"]

        records.append({
            "case_id": prediction["case_id"],
            "detector_state": state,
            "disposition": disposition(state),
            "reason": prediction.get(
                "result", {}
            ).get("reason") or "NOT_REPORTED",
            "vulnerability_confirmed": False,
            "safety_established": False,
        })

    assert len(records) == 60

    counts = Counter(
        row["disposition"] for row in records
    )

    queue = [
        row for row in records
        if row["disposition"] in {
            "ANALYST_REVIEW",
            "MANUAL_ASSESSMENT",
            "INTEGRITY_REVIEW",
        }
    ]

    queued_positives = sum(
        labels[row["case_id"]]["ground_truth"]
        for row in queue
    )

    queued_negatives = (
        len(queue) - queued_positives
    )

    unqueued_positives = sum(
        labels[row["case_id"]]["ground_truth"]
        for row in records
        if row["disposition"]
        == "NO_RECOGNIZED_INDICATOR"
    )

    total_positives = sum(
        row["ground_truth"]
        for row in labels.values()
    )

    summary = {
        "cases": len(records),
        "disposition_counts": dict(counts),
        "review_queue": len(queue),
        "queued_labelled_positives":
            queued_positives,
        "queued_labelled_negatives":
            queued_negatives,
        "unqueued_labelled_positives":
            unqueued_positives,
        "review_queue_fraction":
            round(len(queue) / len(records), 4),
        "positive_queue_reach": round(
            queued_positives / total_positives,
            4
        ),
        "detector_states_changed": 0,
        "records": records,
    }

    output_modes[mode] = summary

    print("\n" + mode.upper())
    print("-" * 45)

    for name, count in counts.items():

        print(name, ":", count)

    print("Review queue:", len(queue))

    print(
        "Queued labelled positives:",
        queued_positives
    )

    print(
        "Queued labelled negatives:",
        queued_negatives
    )

    print(
        "Unqueued labelled positives:",
        unqueued_positives
    )

    print(
        "Positive queue reach:",
        summary["positive_queue_reach"]
    )

report = {
    "packet": "5F",
    "validation_type":
        "POST_HOC_OPERATIONAL_TRIAGE_ANALYSIS",
    "independently_validated": False,
    "detector_modified": False,
    "external_requests": 0,
    "prediction_sha256":
        predictions["prediction_sha256"],
    "modes": output_modes,
}

output = WORK / "triage_policy_results.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Detector states modified: 0")
print("New confirmations: 0")
print("External requests: 0")
print("Triage design: COMPLETE")
print("Independent validation: PENDING")
print("Results:", output.relative_to(ROOT))

