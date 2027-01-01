import ast
import json
import hashlib

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "validation/sqli_batch01"

SOURCE = ROOT / "core/sql_error_indicator.py"

def sha(data):

    return hashlib.sha256(data).hexdigest()


print("\nSQLI PACKET 5E")
print("DECISION-PATH INVESTIGATION")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

diagnosis = json.loads(
    (WORK / "failure_diagnosis.json").read_text()
)

predictions = json.loads(
    (WORK / "predictions.json").read_text()
)

source_bytes = SOURCE.read_bytes()

expected = freeze["files"][
    "core/sql_error_indicator.py"
]["sha256"]

assert sha(source_bytes) == expected

assert (
    diagnosis["prediction_sha256"]
    == predictions["prediction_sha256"]
)

print("Frozen detector integrity: PASS")
print("Diagnosis provenance: PASS")

source = source_bytes.decode("utf-8")
tree = ast.parse(source)

parents = {}

for parent in ast.walk(tree):

    for child in ast.iter_child_nodes(parent):

        parents[child] = parent


def enclosing_function(node):

    while node in parents:

        node = parents[node]

        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        ):

            return node.name

    return "module"


def locate_reason(reason):

    locations = []

    for node in ast.walk(tree):

        if not isinstance(node, ast.Constant):

            continue

        if not isinstance(node.value, str):

            continue

        if node.value == reason:

            locations.append({
                "line": node.lineno,
                "function": enclosing_function(node),
            })

    return locations


selected = (
    "supported_positive_detected",
    "supported_positive_missed",
    "supported_positive_abstained",
    "near_miss",
    "negative",
)

traces = []

for group in selected:

    records = diagnosis["groups"][group]["records"]

    print("\n" + group.upper())
    print("Cases:", len(records))

    reasons = Counter(
        row["reason"] for row in records
    )

    for reason, count in reasons.items():

        locations = locate_reason(reason)

        trace = {
            "group": group,
            "reason": reason,
            "count": count,
            "source_locations": locations,
        }

        traces.append(trace)

        print("\nReason:", reason)
        print("Occurrences:", count)

        if locations:

            for location in locations:

                print(
                    "Function:",
                    location["function"],
                    "| Line:",
                    location["line"]
                )

        else:

            print(
                "Source location: unresolved "
                "(possibly constructed dynamically)"
            )

resolved = sum(
    bool(row["source_locations"])
    for row in traces
)

unresolved = len(traces) - resolved

report = {
    "packet": "5E",
    "source": str(SOURCE.relative_to(ROOT)),
    "source_sha256": sha(source_bytes),
    "prediction_sha256":
        predictions["prediction_sha256"],
    "independently_validated": False,
    "detector_modified": False,
    "external_requests": 0,
    "resolved_reason_groups": resolved,
    "unresolved_reason_groups": unresolved,
    "traces": traces,
}

output = WORK / "decision_trace.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Resolved reason groups:", resolved)
print("Unresolved reason groups:", unresolved)
print("Detector modified: NO")
print("External requests: 0")
print("Decision trace: COMPLETE")
print("Results:", output.relative_to(ROOT))

