import json
import hashlib
import zipfile

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "validation/sqli_batch01"

NAME = "SQLi_Batch01_Supplementary_Dataset.zip"

archive = next(
    (
        p for p in (
            Path.home() / "storage/downloads" / NAME,
            Path("/sdcard/Download") / NAME,
            ROOT / NAME,
        )
        if p.is_file()
    ),
    None
)

if archive is None:

    raise SystemExit("Dataset archive not found")


def sha(data):

    return hashlib.sha256(data).hexdigest()


def canonical(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def divide(a, b):

    return round(a / b, 4) if b else None


print("\nSQLI PACKET 5C-3")
print("SUPPLEMENTARY LABEL COMPARISON")
print("=" * 45)

predictions = json.loads(
    (WORK / "predictions.json").read_text()
)

rows = predictions["results"]

if sha(canonical(rows)) != predictions["prediction_sha256"]:

    raise RuntimeError("Prediction fingerprint mismatch")

print("Prediction integrity: PASS")

if len(rows) != 240:

    raise RuntimeError("Unexpected prediction count")

if predictions["ground_truth_labels_loaded"]:

    raise RuntimeError(
        "Prediction authoring was not label-separated"
    )

with zipfile.ZipFile(archive) as z:

    manifest = json.loads(
        z.read("manifest.json")
    )

    if manifest["dataset_sha256"] != predictions["dataset_sha256"]:

        raise RuntimeError("Dataset fingerprint mismatch")

    if sha(canonical(manifest["files"])) != manifest["dataset_sha256"]:

        raise RuntimeError("Dataset manifest changed")

    label_bytes = z.read("labels.json")

    if sha(label_bytes) != manifest["files"]["labels.json"]["sha256"]:

        raise RuntimeError("Label fingerprint mismatch")

    labels = json.loads(label_bytes)

print("Label integrity: PASS")

label_map = {
    row["case_id"]: row
    for row in labels
}

if len(labels) != 60 or len(label_map) != 60:

    raise RuntimeError("Invalid label count")

prediction_ids = {
    row["case_id"]
    for row in rows
}

if prediction_ids != set(label_map):

    raise RuntimeError("Prediction/label ID mismatch")

expected_keys = {
    (case_id, mode, observation)
    for case_id in label_map
    for mode in ("strict", "exploratory")
    for observation in ("test", "control")
}

actual_keys = {
    (
        row["case_id"],
        row["mode"],
        row["observation"]
    )
    for row in rows
}

if actual_keys != expected_keys:

    raise RuntimeError("Incomplete replay matrix")

print("Case matching: 60/60")

DECIDED = {
    "NO_FINDING",
    "INDICATOR",
    "CONFIRMED",
}

ALERTS = {
    "INDICATOR",
    "CONFIRMED",
}


def score(mode):

    subset = [
        row for row in rows
        if row["mode"] == mode
        and row["observation"] == "test"
    ]

    tp = fp = tn = fn = 0
    positives = 0
    negatives = 0
    abstentions = 0
    positive_abstentions = 0
    negative_abstentions = 0

    supported_positives = 0
    supported_alerts = 0
    supported_misses = 0
    supported_abstentions = 0

    confirmations = 0
    false_confirmations = 0

    details = []
    by_category = {}

    for prediction in subset:

        label = label_map[
            prediction["case_id"]
        ]

        state = prediction["state"]
        truth = label["ground_truth"]
        category = label["category"]

        by_category.setdefault(
            category,
            Counter()
        )[state] += 1

        if truth:
            positives += 1
        else:
            negatives += 1

        if state == "CONFIRMED":

            confirmations += 1

            if not truth:
                false_confirmations += 1

        supported = (
            truth
            and label["evidence_assessment"]
            == "supports_vulnerability"
        )

        if supported:

            supported_positives += 1

            if state in ALERTS:

                supported_alerts += 1

            elif state == "NO_FINDING":

                supported_misses += 1

            else:

                supported_abstentions += 1

        if state not in DECIDED:

            abstentions += 1

            if truth:

                positive_abstentions += 1

            else:

                negative_abstentions += 1

        elif state in ALERTS:

            if truth:

                tp += 1

            else:

                fp += 1

        elif truth:

            fn += 1

        else:

            tn += 1

        details.append({
            "case_id": prediction["case_id"],
            "category": category,
            "ground_truth": truth,
            "evidence_assessment":
                label["evidence_assessment"],
            "state": state,
        })

    controls = Counter(
        row["state"] for row in rows
        if row["mode"] == mode
        and row["observation"] == "control"
    )

    return {
        "cases": len(subset),
        "positives": positives,
        "negatives": negatives,

        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,

        "review_precision": divide(tp, tp + fp),

        "overall_review_recall": divide(
            tp,
            positives
        ),

        "classified_review_recall": divide(
            tp,
            tp + fn
        ),

        "classified_review_fpr": divide(
            fp,
            fp + tn
        ),

        "coverage": divide(
            len(subset) - abstentions,
            len(subset)
        ),

        "abstentions": abstentions,

        "positive_abstentions":
            positive_abstentions,

        "negative_abstentions":
            negative_abstentions,

        "evidence_supported_positives":
            supported_positives,

        "evidence_supported_alerts":
            supported_alerts,

        "evidence_supported_misses":
            supported_misses,

        "evidence_supported_abstentions":
            supported_abstentions,

        "evidence_conditioned_recall": divide(
            supported_alerts,
            supported_positives
        ),

        "confirmations": confirmations,

        "false_confirmations":
            false_confirmations,

        "control_states": dict(controls),

        "category_states": {
            key: dict(value)
            for key, value in by_category.items()
        },

        "details": details,
    }


results = {}

for mode in ("strict", "exploratory"):

    result = score(mode)
    results[mode] = result

    print("\n" + mode.upper())
    print("-" * 45)

    for key, value in result.items():

        if key != "details":

            print(key, ":", value)

report = {
    "packet": "5C-3",
    "dataset_status": (
        "SEMI_INDEPENDENT_SUPPLEMENTARY"
    ),
    "independently_validated": False,
    "prediction_sha256":
        predictions["prediction_sha256"],
    "labels_sha256": sha(label_bytes),
    "external_requests": 0,
    "results": results,
}

output = WORK / "supplementary_metrics.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Matched cases: 60/60")
print("Prediction fingerprint: PASS")
print("Label fingerprint: PASS")
print("External requests: 0")
print("Supplementary evaluation: COMPLETE")
print("Independent validation: PENDING")
print("Results:", output.relative_to(ROOT))

