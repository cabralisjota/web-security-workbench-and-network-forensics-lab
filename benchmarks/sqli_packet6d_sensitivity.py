import json
import hashlib
import sys

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

WORK = ROOT / "validation/sqli_controlled_6c"

def canonical(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def sha(data):

    return hashlib.sha256(data).hexdigest()


def require(condition, message):

    if not condition:
        raise RuntimeError(message)

    print("PASS", message)


print("\nSQLI PACKET 6D")
print("CONTROLLED RESPONSE SENSITIVITY")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

for relative, metadata in freeze["files"].items():

    path = ROOT / relative

    require_path = sha(path.read_bytes())

    if require_path != metadata["sha256"]:

        raise RuntimeError(
            f"Frozen file changed: {relative}"
        )

print("Frozen files verified:", len(freeze["files"]))

manifest = json.loads(
    (WORK / "manifest.json").read_text()
)

observations = json.loads(
    (WORK / "observations.json").read_text()
)

labels = json.loads(
    (WORK / "labels.json").read_text()
)

original = json.loads(
    (WORK / "predictions.json").read_text()
)

previous = json.loads(
    (WORK / "controlled_results.json").read_text()
)

require(
    manifest["baseline_id"] == freeze["baseline_id"],
    "Baseline identity"
)

require(
    sha(canonical(observations))
    == manifest["observation_sha256"],
    "Observation integrity"
)

require(
    sha(canonical(labels))
    == manifest["label_sha256"],
    "Label integrity"
)

require(
    len(observations) == len(labels) == len(original) == 54,
    "54 complete controlled cases"
)

label_map = {
    row["case_id"]: row
    for row in labels
}

original_map = {
    row["case_id"]: row
    for row in original
}

ids = {
    row["case_id"]
    for row in observations
}

require(
    len(ids) == 54
    and ids == set(label_map)
    and ids == set(original_map),
    "Unique matching case identifiers"
)

print("\nORIGINAL PACKET 6C RESULTS")
print("-" * 45)

for key in (
    "genuine_diagnostics",
    "genuine_indicators",
    "genuine_abstentions",
    "diagnostic_recognition_rate",
):

    print(key, ":", previous[key])

network_attempts = []

def network_guard(event, args):

    if event in {
        "socket.__new__",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.sendto",
        "subprocess.Popen",
        "os.system",
    }:

        network_attempts.append(event)

        raise PermissionError(
            "External operation disabled"
        )

sys.addaudithook(network_guard)

from core.sql_error_indicator import detect

rows = []

for case in observations:

    for status in (200, 500):

        result = detect(
            case["body"].encode("utf-8"),
            case["mime"],
            status=status,
            complete=True,
            content_encoding="identity",
        )

        rows.append({
            "case_id": case["case_id"],
            "status": status,
            "state": result.get("state"),
            "reason": result.get("reason"),
        })

require(
    len(rows) == 108,
    "108 matched replay calls"
)

replayed = {
    (row["case_id"], row["status"]): row
    for row in rows
}

differences = []

for case in observations:

    cid = case["case_id"]

    reference = original_map[cid]

    current = replayed[
        (cid, case["status"])
    ]

    if (
        current["state"] != reference["state"]
        or current["reason"] != reference["reason"]
    ):

        differences.append(cid)

print(
    "\nOriginal prediction differences:",
    len(differences)
)

groups = {}

for row in rows:

    label = label_map[row["case_id"]]

    key = (
        label["category"],
        row["status"],
    )

    groups.setdefault(key, Counter())[
        row["state"]
    ] += 1

print("\nSTATUS SENSITIVITY")

for (category, status), counts in sorted(groups.items()):

    print(
        category.upper(),
        status,
        dict(counts)
    )

print("\nGENUINE DIAGNOSTICS BY FORMAT")

for mime in (
    "application/json",
    "text/html",
    "text/plain",
):

    for status in (200, 500):

        counts = Counter(
            replayed[(case["case_id"], status)]["state"]
            for case in observations
            if case["mime"] == mime
            and label_map[case["case_id"]]["category"]
            == "genuine"
        )

        print(
            mime,
            status,
            dict(counts)
        )

print("\nGENUINE DIAGNOSTIC MECHANISMS")

mechanisms = sorted({
    row["mechanism"]
    for row in labels
})

for mechanism in mechanisms:

    print("\n", mechanism)

    for status in (200, 500):

        counts = Counter(
            row["state"]
            for row in rows
            if row["status"] == status
            and label_map[row["case_id"]]["category"]
            == "genuine"
            and label_map[row["case_id"]]["mechanism"]
            == mechanism
        )

        print(status, dict(counts))

changed = sum(
    replayed[(cid, 200)]["state"]
    != replayed[(cid, 500)]["state"]
    for cid in ids
)

report = {
    "packet": "6D",
    "baseline_id": freeze["baseline_id"],
    "cases": 54,
    "replay_calls": len(rows),
    "original_prediction_differences": differences,
    "status_sensitive_cases": changed,
    "network_attempts": len(network_attempts),
    "detector_modified": False,
    "sql_injection_accuracy_established": False,
    "independently_validated": False,
    "results": rows,
}

output = WORK / "sensitivity_results.json"

with output.open("x") as handle:

    json.dump(report, handle, indent=2)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Original cases: 54")
print("Replay calls: 108")
print("Original prediction differences:", len(differences))
print("Status-sensitive cases:", changed)
print("Network attempts:", len(network_attempts))
print("Detector modified: NO")
print("Sensitivity analysis: COMPLETE")
print("Results:", output.relative_to(ROOT))

