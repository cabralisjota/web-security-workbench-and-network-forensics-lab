import json
import hashlib

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]

source = ROOT / "sqli_packet4_validation.json"
integrity = ROOT / "sqli_packet4b_evidence.json"

original = source.read_bytes()
data = json.loads(original)
audit = json.loads(integrity.read_text())

rows = data["results"]

DECIDED = {
    "NO_FINDING",
    "INDICATOR",
    "CONFIRMED",
}

ALERTS = {
    "INDICATOR",
    "CONFIRMED",
}

labelled = []

for row in rows:

    truth = row.get("ground_truth")

    if truth is None:
        continue

    if type(truth) is not bool:
        raise ValueError(
            f"Unexpected ground truth: {truth!r}"
        )

    labelled.append(row)

if not labelled:
    raise ValueError("No labelled cases found")


def divide(a, b):
    return round(a / b, 4) if b else None


def metrics(cases, accepted_states):

    tp = fp = tn = fn = abstentions = 0

    for row in cases:

        state = row["actual"]
        truth = row["ground_truth"]

        if state not in DECIDED:
            abstentions += 1
            continue

        predicted = state in accepted_states

        if predicted and truth:
            tp += 1

        elif predicted and not truth:
            fp += 1

        elif not predicted and truth:
            fn += 1

        else:
            tn += 1

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": divide(tp, tp + fp),
        "recall": divide(tp, tp + fn),
        "f1": divide(
            2 * tp,
            2 * tp + fp + fn
        ),
        "false_positive_rate": divide(
            fp,
            fp + tn
        ),
        "coverage": divide(
            len(cases) - abstentions,
            len(cases)
        ),
        "abstentions": abstentions,
    }


def analyze(cases):

    states = Counter(
        row["actual"] for row in cases
    )

    false_indicators = [
        row for row in cases
        if row["actual"] == "INDICATOR"
        and row["ground_truth"] is False
    ]

    false_confirmations = [
        row for row in cases
        if row["actual"] == "CONFIRMED"
        and row["ground_truth"] is False
    ]

    missed = [
        row for row in cases
        if row["actual"] == "NO_FINDING"
        and row["ground_truth"] is True
    ]

    near_miss_indicators = [
        row for row in false_indicators
        if "near_miss" in row["name"].lower()
    ]

    return {
        "cases": len(cases),
        "states": dict(states),

        "review_metrics": metrics(
            cases,
            ALERTS
        ),

        "confirmation_metrics": metrics(
            cases,
            {"CONFIRMED"}
        ),

        "false_indicators": len(false_indicators),

        "near_miss_false_indicators": len(
            near_miss_indicators
        ),

        "false_confirmations": len(
            false_confirmations
        ),

        "missed_findings": len(missed),

        "false_indicator_cases": [
            row["name"]
            for row in false_indicators
        ],

        "false_confirmation_cases": [
            row["name"]
            for row in false_confirmations
        ],
    }


methods = sorted({
    row["method"] for row in labelled
})

per_method = {}

print("\nSQLI PACKET 4C")
print("FALSE-POSITIVE DISAGGREGATION")
print("=" * 42)

for method in methods:

    cases = [
        row for row in labelled
        if row["method"] == method
    ]

    result = analyze(cases)
    per_method[method] = result

    review = result["review_metrics"]
    confirmation = result["confirmation_metrics"]

    print("\n" + method.upper())
    print("Cases:", result["cases"])
    print("States:", result["states"])
    print("Review precision:", review["precision"])
    print("Review FPR:", review["false_positive_rate"])

    print(
        "Confirmation precision:",
        confirmation["precision"]
    )

    print(
        "Confirmation FPR:",
        confirmation["false_positive_rate"]
    )

    print(
        "False indicators:",
        result["false_indicators"]
    )

    print(
        "Near-miss false indicators:",
        result["near_miss_false_indicators"]
    )

    print(
        "False confirmations:",
        result["false_confirmations"]
    )

    print(
        "Missed findings:",
        result["missed_findings"]
    )

    print(
        "Abstentions:",
        review["abstentions"]
    )

overall = analyze(labelled)

state_passes = sum(
    row["expected"] == row["actual"]
    for row in rows
)

report = {
    "packet": "4C",
    "timestamp": datetime.now(
        timezone.utc
    ).isoformat(),
    "validation_type": "synthetic_metric_review",
    "independently_validated": False,
    "source_sha256": hashlib.sha256(
        original
    ).hexdigest(),
    "labelled_cases": len(labelled),
    "state_tests": len(rows),
    "state_passes": state_passes,
    "evidence_tests": audit["total_tests"],
    "evidence_passes": audit["passed"],
    "external_requests": 0,
    "metrics_exclude_abstentions": True,
    "overall": overall,
    "per_method": per_method,
}

output = ROOT / "sqli_packet4c_metrics.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 42)
print("Labelled cases:", len(labelled))
print("False indicators:", overall["false_indicators"])

print(
    "Near-miss false indicators:",
    overall["near_miss_false_indicators"]
)

print(
    "False confirmations:",
    overall["false_confirmations"]
)

print(
    "Missed findings:",
    overall["missed_findings"]
)

print(
    "Review FPR:",
    overall["review_metrics"]["false_positive_rate"]
)

print(
    "Confirmation FPR:",
    overall["confirmation_metrics"]["false_positive_rate"]
)

print(
    "Review coverage:",
    overall["review_metrics"]["coverage"]
)

print(
    "State tests:",
    state_passes,
    "/",
    len(rows)
)

print("External requests: 0")
print("Independent validation: PENDING")
print("Results:", output.name)

