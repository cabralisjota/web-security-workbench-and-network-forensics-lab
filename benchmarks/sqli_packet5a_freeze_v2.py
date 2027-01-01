import json
import hashlib
import sys
import platform

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]

OUTPUT = ROOT / "sqli_packet5a_freeze_v2.json"

def sha256(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def load(name):

    return json.loads(
        (ROOT / name).read_text()
    )


def require(condition, message):

    if not condition:
        raise RuntimeError(message)

    print("PASS", message)


def ratio(a, b):

    return round(a / b, 4) if b else None


print("\nSQLI PACKET 5A V2")
print("SCIENTIFIC VALIDATION FREEZE")
print("=" * 45)

if OUTPUT.exists():

    sys.exit(
        "Freeze already exists. Preserve or rename "
        "the existing manifest before re-freezing."
    )

original_freeze = (
    ROOT / "sqli_packet5a_freeze.json"
)

if original_freeze.exists():

    print("Original freeze preserved.")

p4 = load("sqli_packet4_validation.json")
p4b = load("sqli_packet4b_evidence.json")
p4c = load("sqli_packet4c_metrics.json")

print("\nREGRESSION VERIFICATION")

require(
    p4["generated_cases"] == 360,
    "360 development cases"
)

require(
    p4["boundary_cases"] == 8,
    "8 boundary cases"
)

require(
    p4["state_tests_passed"]
    == p4["state_tests_total"]
    == 368,
    "368/368 state tests"
)

require(
    len(p4["remediation_results"]) == 5
    and all(
        row["passed"] is True
        for row in p4["remediation_results"]
    ),
    "5/5 remediation tests"
)

require(
    not p4["failed_cases"],
    "No failed development cases"
)

require(
    p4b["passed"] == p4b["total_tests"] == 68,
    "68/68 evidence integrity tests"
)

require(
    p4b["exceptions"] == 0,
    "No evidence exceptions"
)

require(
    p4["unsupported_confirmations"] == 0
    and p4b["unsupported_confirmations"] == 0,
    "No unsupported confirmations"
)

require(
    p4c["overall"]["false_confirmations"] == 0,
    "No synthetic false confirmations"
)

require(
    p4["external_requests"] == 0
    and p4c["external_requests"] == 0
    and p4b["blocked_network_attempts"] == 0,
    "Network isolation"
)

print("\nSOURCE INTEGRITY")

require(
    sha256(ROOT / "sqli_packet4_validation.json")
    == p4c["source_sha256"],
    "Packet 4C input report unchanged"
)

previous_sources = {
    "confirmation.py":
        ROOT / "core/sqli/confirmation.py",

    "packet4_validation.py":
        ROOT / "benchmarks/sqli_packet4_validation.py",
}

for name, path in previous_sources.items():

    require(
        sha256(path)
        == p4b["source_fingerprints"][name],
        f"Source unchanged: {name}"
    )


print("\nMETRIC INTERPRETATION")

labelled = [
    row for row in p4["results"]
    if type(row.get("ground_truth")) is bool
]

require(
    len(labelled) == 360,
    "360 labelled development cases"
)

decided_states = {
    "NO_FINDING",
    "INDICATOR",
    "CONFIRMED",
}

decided = [
    row for row in labelled
    if row["actual"] in decided_states
]

classified_negatives = [
    row for row in decided
    if row["ground_truth"] is False
]

near_misses = [
    row for row in labelled
    if "near_miss" in row["name"].lower()
    and row["ground_truth"] is False
]

decided_near_misses = [
    row for row in near_misses
    if row["actual"] in decided_states
]

false_indicators = [
    row for row in classified_negatives
    if row["actual"] == "INDICATOR"
]

near_miss_indicators = [
    row for row in decided_near_misses
    if row["actual"] == "INDICATOR"
]

false_confirmations = [
    row for row in classified_negatives
    if row["actual"] == "CONFIRMED"
]

require(
    len(false_indicators) == 100
    and len(near_miss_indicators) == 100,
    "False indicators attributable to near-misses"
)

require(
    len(false_confirmations) == 0,
    "Confirmation integrity"
)

metrics = {
    "labelled_cases": len(labelled),

    "classified_cases": len(decided),

    "abstentions": len(labelled) - len(decided),

    "review_coverage": ratio(
        len(decided),
        len(labelled)
    ),

    "false_indicators": len(false_indicators),

    "false_confirmations": len(false_confirmations),

    "review_false_positive_rate": ratio(
        len(false_indicators)
        + len(false_confirmations),
        len(classified_negatives)
    ),

    "confirmation_false_positive_rate": ratio(
        len(false_confirmations),
        len(classified_negatives)
    ),

    "classified_near_miss_indicator_rate": ratio(
        len(near_miss_indicators),
        len(decided_near_misses)
    ),

    "all_near_miss_indicator_rate": ratio(
        len(near_miss_indicators),
        len(near_misses)
    ),
}

for key, value in metrics.items():

    print(f"{key}: {value}")


print("\nMANIFEST CONSTRUCTION")

groups = {
    "core": "core/**/*.py",
    "labs": "labs/**/*.py",
    "benchmarks": "benchmarks/**/*.py",
    "root_python": "*.py",
    "dependencies": "requirements*.txt",
}

files = set()
group_counts = {}

for group, pattern in groups.items():

    matches = {
        path for path in ROOT.glob(pattern)
        if path.is_file()
    }

    files.update(matches)

    group_counts[group] = len(matches)

    print(group, ":", len(matches))

for name in (
    "pyproject.toml",
    "setup.cfg",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
):

    path = ROOT / name

    if path.is_file():
        files.add(path)

reports = [
    "sqli_packet4_validation.json",
    "sqli_packet4b_evidence.json",
    "sqli_packet4c_metrics.json",
]

for name in reports:

    files.add(ROOT / name)

group_counts["reports"] = len(reports)

required = {
    ROOT / "core/sqli/confirmation.py",
    ROOT / "benchmarks/sqli_packet4_validation.py",
    ROOT / "benchmarks/sqli_packet4b_evidence.py",
    ROOT / "benchmarks/sqli_packet4c_metrics.py",
    Path(__file__).resolve(),
}

require(
    required.issubset(files),
    "Required SQLi source files covered"
)

manifest = {}

for path in sorted(files):

    relative = str(
        path.relative_to(ROOT)
    )

    manifest[relative] = {
        "sha256": sha256(path),
        "bytes": path.stat().st_size,
    }

canonical = json.dumps(
    manifest,
    sort_keys=True,
    separators=(",", ":")
).encode()

baseline_id = hashlib.sha256(
    canonical
).hexdigest()

protocol = {
    "independent_cases": 360,
    "cases_per_method": 60,
    "positive_per_method": 20,
    "negative_per_method": 20,
    "near_miss_per_method": 20,
    "author_sees_existing_fixtures": False,
    "author_sees_decision_rules": False,
    "author_sees_detector_outputs": False,
    "labels_locked_before_evaluation": True,
    "translator_sees_expected_labels": False,
    "engine_modified_after_freeze": False,
    "external_requests_allowed": False,
}

freeze = {
    "packet": "5A",
    "revision": 2,

    "timestamp": datetime.now(
        timezone.utc
    ).isoformat(),

    "status": "DEVELOPMENT_BASELINE_FROZEN",

    "independently_validated": False,

    "baseline_id": baseline_id,

    "python_version": platform.python_version(),

    "platform": platform.machine(),

    "file_count": len(manifest),

    "file_groups": group_counts,

    "files": manifest,

    "metrics": metrics,

    "metric_note": (
        "Review FPR includes non-confirming indicators. "
        "Near-miss indicators are reported separately "
        "from false confirmations."
    ),

    "validation_protocol": protocol,

    "independent_author": None,

    "independent_dataset_sha256": None,
}

with OUTPUT.open("x") as handle:

    json.dump(
        freeze,
        handle,
        indent=2
    )

print("\nSQLI CORE MANIFEST")

for name in manifest:

    if name.startswith("core/sqli/"):
        print(name)

print("\nFINAL SUMMARY")
print("=" * 45)
print("State tests: 368/368")
print("Evidence integrity: 68/68")
print("Remediation tests: 5/5")
print("False confirmations: 0")
print("Files fingerprinted:", len(manifest))
print("Baseline ID:", baseline_id)
print("External requests: 0")
print("Development freeze: PASS")
print("Independent validation: PENDING")
print("Results:", OUTPUT.name)

