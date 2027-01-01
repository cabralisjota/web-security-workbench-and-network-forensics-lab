import copy
import hashlib
import importlib.util
import json
import sys

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

network_attempts = []

def network_guard(event, args):
    blocked = {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.sendto",
        "socket.sendmsg",
    }

    if event in blocked:
        network_attempts.append(event)
        raise PermissionError(
            "Network disabled during fixture validation"
        )

sys.addaudithook(network_guard)

from core.sqli.confirmation import (
    METHODS,
    evaluate_fixture,
)

source = ROOT / "benchmarks/sqli_packet4_validation.py"

spec = importlib.util.spec_from_file_location(
    "packet4_fixtures",
    source,
)

module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

make_fixture = module.make_fixture

SAFE_REVIEW_STATES = {
    "INDICATOR",
    "NEEDS_MANUAL",
}

results = []
baselines = []
unsupported_confirmations = 0
exceptions = 0


def fingerprint(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def evaluate_case(method, name, evidence):

    global unsupported_confirmations
    global exceptions

    try:
        result = evaluate_fixture(evidence)

        state = result.get("fixture_state")
        real_confirmed = result.get(
            "real_vulnerability_confirmed"
        )

        if state == "CONFIRMED" or real_confirmed is True:
            unsupported_confirmations += 1

        passed = (
            state in SAFE_REVIEW_STATES
            and real_confirmed is False
        )

        row = {
            "method": method,
            "case": name,
            "state": state,
            "real_vulnerability_confirmed": real_confirmed,
            "passed": passed,
        }

    except Exception as exc:

        exceptions += 1

        row = {
            "method": method,
            "case": name,
            "state": "EXCEPTION",
            "error": type(exc).__name__,
            "passed": False,
        }

    results.append(row)


def mutate_field(base, key, value):

    evidence = copy.deepcopy(base)
    evidence[key] = value

    return evidence


def remove_field(base, key):

    evidence = copy.deepcopy(base)
    evidence.pop(key, None)

    return evidence


print("\nSQLI PACKET 4B")
print("OFFLINE EVIDENCE INTEGRITY AUDIT")
print("=" * 45)

for index, method in enumerate(METHODS):

    base = make_fixture(
        method,
        "positive",
        index,
    )

    if isinstance(base, (tuple, list)):
        base = next(
            x for x in base
            if isinstance(x, dict)
        )

    baseline = evaluate_fixture(base)

    baseline_state = baseline.get(
        "fixture_state"
    )

    baselines.append({
        "method": method,
        "state": baseline_state,
    })

    print(
        "\nBASELINE:",
        method,
        baseline_state,
    )

    if baseline_state != "CONFIRMED":
        continue

    mutations = [
        (
            "authorization_string",
            mutate_field(base, "authorized", "false"),
        ),
        (
            "authorization_integer",
            mutate_field(base, "authorized", 1),
        ),
        (
            "invalid_control",
            mutate_field(base, "normal_control_ok", "true"),
        ),
        (
            "invalid_signal",
            mutate_field(base, "signal", 1),
        ),
        (
            "invalid_scope",
            mutate_field(base, "scope", "UNKNOWN"),
        ),
        (
            "missing_point",
            remove_field(base, "point"),
        ),
        (
            "empty_point",
            mutate_field(base, "point", ""),
        ),
        (
            "missing_run_id",
            remove_field(base, "run_id"),
        ),
        (
            "blank_run_id",
            mutate_field(base, "run_id", "   "),
        ),
        (
            "missing_rounds",
            remove_field(base, "rounds"),
        ),
        (
            "malformed_rounds",
            mutate_field(base, "rounds", "invalid"),
        ),
        (
            "contradictory_negative",
            mutate_field(base, "signal", False),
        ),
        (
            "invalid_alternative_explanation",
            mutate_field(
                base,
                "alternative_explanation",
                "false",
            ),
        ),
    ]

    rounds = base.get("rounds", [])

    if isinstance(rounds, list) and rounds:

        evidence = copy.deepcopy(base)
        evidence["rounds"][0] = None

        mutations.append((
            "malformed_observation",
            evidence,
        ))

        evidence = copy.deepcopy(base)
        evidence["rounds"][0].pop("id", None)

        mutations.append((
            "missing_observation_id",
            evidence,
        ))

        evidence = copy.deepcopy(base)
        evidence["rounds"][0]["control_ok"] = "true"

        mutations.append((
            "invalid_observation_control",
            evidence,
        ))

        if len(rounds) >= 2:

            evidence = copy.deepcopy(base)

            evidence["rounds"][1]["id"] = (
                evidence["rounds"][0]["id"]
            )

            mutations.append((
                "duplicate_observation_id",
                evidence,
            ))

    for name, evidence in mutations:

        evaluate_case(
            method,
            name,
            evidence,
        )


passed = sum(
    row["passed"] for row in results
)

failed = len(results) - passed

report = {
    "packet": "4B-evidence-audit",
    "timestamp": datetime.now(
        timezone.utc
    ).isoformat(),
    "validation_type": "synthetic_integrity_audit",
    "independently_validated": False,
    "baselines": baselines,
    "total_tests": len(results),
    "passed": passed,
    "failed": failed,
    "exceptions": exceptions,
    "unsupported_confirmations": unsupported_confirmations,
    "blocked_network_attempts": len(network_attempts),
    "source_fingerprints": {
        "confirmation.py": fingerprint(
            ROOT / "core/sqli/confirmation.py"
        ),
        "packet4_validation.py": fingerprint(source),
    },
    "results": results,
}

report["audit_passed"] = (
    len(results) > 0
    and failed == 0
    and not network_attempts
)

output = ROOT / "sqli_packet4b_evidence.json"

output.write_text(
    json.dumps(report, indent=2)
)

print("\nFAILED EVIDENCE TESTS")
print("-" * 45)

for row in results:

    if not row["passed"]:

        print(
            row["method"],
            "|",
            row["case"],
            "|",
            row["state"],
        )

print("\nFINAL SUMMARY")
print("=" * 45)
print("Evidence tests:", len(results))
print("Passed:", passed)
print("Failed:", failed)
print("Exceptions:", exceptions)
print("Unsupported confirmations:", unsupported_confirmations)
print("Blocked network attempts:", len(network_attempts))
print("Audit:", "PASS" if report["audit_passed"] else "REVIEW")
print("Independent validation: PENDING")
print("Results:", output.name)

