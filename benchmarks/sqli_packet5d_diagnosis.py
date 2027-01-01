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


print("\nSQLI PACKET 5D")
print("FAILURE DIAGNOSIS")
print("=" * 45)

predictions = json.loads(
    (WORK / "predictions.json").read_text()
)

metrics = json.loads(
    (WORK / "supplementary_metrics.json").read_text()
)

observation_bytes = (
    WORK / "observations.json"
).read_bytes()

observations = json.loads(
    observation_bytes
)

assert (
    sha(canonical(predictions["results"]))
    == predictions["prediction_sha256"]
)

assert (
    metrics["prediction_sha256"]
    == predictions["prediction_sha256"]
)

assert (
    sha(observation_bytes)
    == predictions["observations_sha256"]
)

print("Input integrity: PASS")

case_map = {
    row["case_id"]: row
    for row in observations
}

labels = {
    row["case_id"]: row
    for row in metrics["results"]["exploratory"]["details"]
}

test_predictions = [
    row for row in predictions["results"]
    if row["mode"] == "exploratory"
    and row["observation"] == "test"
]

groups = {
    "supported_positive_detected": [],
    "supported_positive_missed": [],
    "supported_positive_abstained": [],
    "other_positive": [],
    "negative": [],
    "near_miss": [],
}

for prediction in test_predictions:

    case_id = prediction["case_id"]

    label = labels[case_id]

    case = case_map[case_id]

    observation = next(
        obs for obs in case["observations"]
        if obs["kind"] == "test"
    )

    result = prediction.get("result", {})

    state = prediction["state"]

    reason = str(
        result.get(
            "reason",
            "NOT_REPORTED"
        )
    )

    record = {
        "case_id": case_id,
        "state": state,
        "reason": reason,
        "mime": observation["mime"],
        "http_status": observation["status"],
        "body_length": len(
            observation["body_excerpt"]
        ),
        "families": result.get("families", []),
        "category": label["category"],
        "evidence_assessment":
            label["evidence_assessment"],
    }

    if label["ground_truth"]:

        if (
            label["evidence_assessment"]
            == "supports_vulnerability"
        ):

            if state == "INDICATOR":

                group = "supported_positive_detected"

            elif state == "NO_FINDING":

                group = "supported_positive_missed"

            else:

                group = "supported_positive_abstained"

        else:

            group = "other_positive"

    elif label["category"] == "near_miss":

        group = "near_miss"

    else:

        group = "negative"

    groups[group].append(record)


summary = {}

for name, records in groups.items():

    reasons = Counter(
        row["reason"] for row in records
    )

    mime_types = Counter(
        row["mime"] for row in records
    )

    statuses = Counter(
        str(row["http_status"])
        for row in records
    )

    states = Counter(
        row["state"] for row in records
    )

    summary[name] = {
        "count": len(records),
        "states": dict(states),
        "reasons": dict(reasons),
        "mime_types": dict(mime_types),
        "http_statuses": dict(statuses),
        "records": records,
    }

    print("\n" + name.upper())
    print("Cases:", len(records))
    print("States:", dict(states))
    print("MIME types:", dict(mime_types))
    print("HTTP statuses:", dict(statuses))

    print("Detector reasons:")

    for reason, count in reasons.items():

        print(f"  {count} | {reason}")


report = {
    "packet": "5D",
    "dataset_status":
        "SEMI_INDEPENDENT_SUPPLEMENTARY",
    "prediction_sha256":
        predictions["prediction_sha256"],
    "detector_modified": False,
    "external_requests": 0,
    "independently_validated": False,
    "groups": summary,
}

output = WORK / "failure_diagnosis.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)

print(
    "Supported positives detected:",
    len(groups["supported_positive_detected"])
)

print(
    "Supported positives missed:",
    len(groups["supported_positive_missed"])
)

print(
    "Supported positives abstained:",
    len(groups["supported_positive_abstained"])
)

print("Detector modified: NO")
print("External requests: 0")
print("Diagnosis: COMPLETE")
print("Results:", output.relative_to(ROOT))

