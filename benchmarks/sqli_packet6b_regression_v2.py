import json
import hashlib
import shutil
import subprocess
import tempfile
import sys
import ast

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "validation/sqli_batch01"

def sha(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def require(condition, message):

    if not condition:
        raise RuntimeError(message)

    print("PASS", message)


print("\nSQLI PACKET 6B V2")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

canonical = json.dumps(
    freeze["files"],
    sort_keys=True,
    separators=(",", ":")
).encode()

require(
    hashlib.sha256(canonical).hexdigest()
    == freeze["baseline_id"],
    "Baseline manifest integrity"
)


def verify_freeze():

    changed = []

    for name, metadata in freeze["files"].items():

        path = ROOT / name

        if not path.is_file():

            changed.append(name)

        elif sha(path) != metadata["sha256"]:

            changed.append(name)

    require(
        not changed,
        f"Frozen files unchanged: {len(freeze['files'])}; changed: {changed}"
    )


verify_freeze()

scripts = [
    "benchmarks/sqli_packet4_validation.py",
    "benchmarks/sqli_packet4b_evidence.py",
    "benchmarks/sqli_packet4c_metrics.py",
]

for script in scripts:

    tree = ast.parse(
        (ROOT / script).read_text()
    )

    references = []

    for node in ast.walk(tree):

        if isinstance(node, ast.Attribute):

            name = ast.unparse(node)

            if (
                name == "sys.argv"
                or name.startswith("subprocess.")
                or name in {"os.system", "os.popen"}
            ):

                references.append(name)

        if isinstance(node, ast.Import):

            if any(
                alias.name == "argparse"
                for alias in node.names
            ):

                references.append("argparse")

        if isinstance(node, ast.ImportFrom):

            if node.module in {
                "argparse", "subprocess"
            }:

                references.append(node.module)

    require(
        not references,
        f"Execution preflight: {script}; references: {references}"
    )

runner = """
import runpy
import sys
from pathlib import Path

attempts = []

def guard(event, args):

    blocked = {
        "socket.__new__",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.sendto",
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.fork",
    }

    if event in blocked:

        attempts.append(event)

        raise PermissionError(event)

sys.addaudithook(guard)

script = sys.argv[1]
sys.argv = [script]

sys.path.insert(0, str(Path.cwd()))

try:
    runpy.run_path(
        script,
        run_name="__main__"
    )
finally:
    print("AUDIT_BLOCKED_ATTEMPTS:", len(attempts))
"""

with tempfile.TemporaryDirectory(
    prefix="sqli_regression_"
) as temp:

    sandbox = Path(temp)

    for name in freeze["files"]:

        rel = Path(name)

        if rel.is_absolute() or ".." in rel.parts:
            raise RuntimeError("Invalid manifest path")

        destination = sandbox / rel

        destination.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        shutil.copy2(
            ROOT / rel,
            destination
        )

    reports = [
        "sqli_packet4_validation.json",
        "sqli_packet4b_evidence.json",
        "sqli_packet4c_metrics.json",
    ]

    for name in reports:

        (sandbox / name).unlink(
            missing_ok=True
        )

    for script in scripts:

        print("\nRUNNING:", script)

        process = subprocess.run(
            [
                sys.executable,
                "-c",
                runner,
                script,
            ],
            cwd=sandbox,
            capture_output=True,
            text=True,
            timeout=180,
        )

        if process.returncode != 0:

            print(process.stdout[-3000:])
            print(process.stderr[-3000:])

            raise RuntimeError(
                f"Execution failed: {script}"
            )

        markers = [
            line for line in process.stdout.splitlines()
            if line.startswith(
                "AUDIT_BLOCKED_ATTEMPTS:"
            )
        ]

        require(
            markers == [
                "AUDIT_BLOCKED_ATTEMPTS: 0"
            ],
            "No blocked covered operations"
        )

    p4, p4b, p4c = [
        json.loads(
            (sandbox / name).read_text()
        )
        for name in reports
    ]

    require(
        p4["state_tests_passed"]
        == p4["state_tests_total"] == 368,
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
        p4b["passed"] == p4b["total_tests"] == 68,
        "68/68 evidence tests"
    )

    require(
        p4["unsupported_confirmations"] == 0
        and p4b["unsupported_confirmations"] == 0
        and p4c["overall"]["false_confirmations"] == 0,
        "No unsupported or false confirmations"
    )

    require(
        p4["external_requests"] == 0
        and p4c["external_requests"] == 0
        and p4b["blocked_network_attempts"] == 0,
        "Offline development regression"
    )

verify_freeze()

metrics = json.loads(
    (WORK / "supplementary_metrics.json")
    .read_text()
)

results = metrics["results"]["exploratory"]

report = {
    "packet": "6B",
    "revision": 2,
    "baseline_id": freeze["baseline_id"],
    "development_regression": "PASS",
    "state_tests": 368,
    "remediation_tests": 5,
    "evidence_tests": 68,
    "original_snapshot_unchanged": True,
    "supplementary_recall_unresolved": True,
    "supplementary_detection_recall":
        results["overall_review_recall"],
    "supplementary_evidence_conditioned_recall":
        results["evidence_conditioned_recall"],
    "supplementary_indicator_precision":
        results["review_precision"],
    "indicator_count":
        results["tp"] + results["fp"],
    "independently_validated": False,
    "external_requests": 0,
    "note": (
        "Development regression demonstrates "
        "reproducibility only, not improved "
        "detection recall."
    ),
}

output = WORK / "development_regression_v2.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFINAL SUMMARY")
print("=" * 45)

print(json.dumps(report, indent=2))

print("\nResults:", output.relative_to(ROOT))

