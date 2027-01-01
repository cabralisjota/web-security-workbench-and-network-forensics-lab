import ast
import json
import hashlib
import zipfile

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

NAME = "SQLi_Batch01_Supplementary_Dataset.zip"

candidates = [
    Path.home() / "storage/downloads" / NAME,
    Path("/sdcard/Download") / NAME,
    ROOT / NAME,
]

archive = next(
    (p for p in candidates if p.is_file()),
    None
)

if archive is None:
    raise SystemExit(
        "Dataset ZIP not found. Download it to Android "
        "Downloads and run termux-setup-storage if needed."
    )


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def require(condition, message):

    if not condition:
        raise RuntimeError(message)

    print("PASS", message)


print("\nSQLI PACKET 5C-1")
print("OFFLINE REPLAY PREPARATION")
print("=" * 45)

print("\nIMPLEMENTATION INTEGRITY")

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

require(
    sha(canonical(freeze["files"]))
    == freeze["baseline_id"],
    "Baseline manifest integrity"
)

changed = []

for relative, metadata in freeze["files"].items():

    path = ROOT / relative

    if not path.is_file():
        changed.append(relative)
        continue

    if sha(path.read_bytes()) != metadata["sha256"]:
        changed.append(relative)

if changed:

    print("CHANGED OR MISSING FROZEN FILES:")

    for name in changed:
        print(name)

    raise SystemExit("Baseline verification failed")

print("Verified frozen files:", len(freeze["files"]))

print("\nDATASET INTEGRITY")

with zipfile.ZipFile(archive) as z:

    require(
        z.testzip() is None,
        "Archive integrity"
    )

    manifest = json.loads(
        z.read("manifest.json")
    )

    require(
        sha(canonical(manifest["files"]))
        == manifest["dataset_sha256"],
        "Dataset manifest integrity"
    )

    for name, metadata in manifest["files"].items():

        content = z.read(name)

        if sha(content) != metadata["sha256"]:
            raise RuntimeError(
                f"Dataset checksum mismatch: {name}"
            )

    print(
        "Verified dataset files:",
        len(manifest["files"])
    )

    observation_bytes = z.read(
        "observations.json"
    )

    cases = json.loads(observation_bytes)

require(
    len(cases) == 60,
    "60 observation cases"
)

require(
    len({row["case_id"] for row in cases}) == 60,
    "60 unique identifiers"
)

statuses = Counter()
observations = 0

for case in cases:

    require_fields = {
        "case_id",
        "method",
        "context",
        "observations",
    }

    if set(case) != require_fields:
        raise RuntimeError(
            "Unexpected observation record fields"
        )

    if case["method"] != "error_based":
        raise RuntimeError(
            "Unexpected vulnerability method"
        )

    rounds = case["observations"]

    if len(rounds) != 2:
        raise RuntimeError(
            "Unexpected observation count"
        )

    kinds = {row["kind"] for row in rounds}

    if kinds != {"test", "control"}:
        raise RuntimeError(
            "Missing test/control observation"
        )

    for row in rounds:

        if type(row["status"]) is not int:
            raise RuntimeError("Invalid HTTP status")

        if not isinstance(row["body_excerpt"], str):
            raise RuntimeError("Invalid response body")

        if not isinstance(row["headers"], dict):
            raise RuntimeError("Invalid headers")

        statuses[row["status"]] += 1
        observations += 1

require(
    observations == 120,
    "120 HTTP observations"
)

print("\nHTTP STATUS DISTRIBUTION")

for status, count in sorted(statuses.items()):
    print(status, ":", count)

destination = ROOT / "validation/sqli_batch01"

destination.mkdir(
    parents=True,
    exist_ok=True
)

output = destination / "observations.json"

if output.exists():

    require(
        output.read_bytes() == observation_bytes,
        "Existing observation file unchanged"
    )

else:

    output.write_bytes(observation_bytes)

print("\nDETECTOR INTERFACE DISCOVERY")

detectors = []

for relative in freeze["files"]:

    path = ROOT / relative

    if path.suffix != ".py":
        continue

    name = path.stem.lower()

    if (
        "sql_error" in name
        or "error_based" in name
        or name == "confirmation"
        or (
            "sqli" in relative.lower()
            and "engine" in name
        )
    ):
        detectors.append(path)

for path in detectors:

    print("\nFILE:", path.relative_to(ROOT))

    tree = ast.parse(
        path.read_text(),
        filename=str(path)
    )

    for node in ast.walk(tree):

        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        ):

            if node.name.startswith("_"):
                continue

            print(
                node.name
                + "("
                + ast.unparse(node.args)
                + ")"
            )

if not detectors:

    print(
        "No matching detector interface identified."
    )

receipt = {
    "packet": "5C-1",
    "baseline_id": freeze["baseline_id"],
    "dataset_sha256": manifest["dataset_sha256"],
    "observations_sha256": sha(observation_bytes),
    "cases": len(cases),
    "observations": observations,
    "status_distribution": dict(statuses),
    "frozen_files_verified": len(freeze["files"]),
    "dataset_status": (
        "SEMI_INDEPENDENT_SUPPLEMENTARY"
    ),
    "ground_truth_labels_loaded": False,
    "detector_executed": False,
    "independently_validated": False,
    "external_requests": 0,
}

receipt_path = (
    destination / "replay_preflight.json"
)

receipt_path.write_text(
    json.dumps(receipt, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)
print("Frozen files:", len(freeze["files"]))
print("Cases prepared:", len(cases))
print("HTTP observations:", observations)
print("Ground-truth labels loaded: NO")
print("Detector executed: NO")
print("External requests: 0")
print("Replay preparation: PASS")
print("Independent validation: PENDING")
print("Results:", receipt_path.relative_to(ROOT))

