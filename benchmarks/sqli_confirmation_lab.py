import copy
import json
from collections import defaultdict

from core.sqli.confirmation import (
    METHODS,
    evaluate_fixture,
    verify_remediation,
)


def fixture(method, signal=True):
    rounds = []

    for i in range(5):
        rounds.append({
            "id": f"fixture-{i}",
            "control_ok": True,
            "baseline": "digest-a",
            "true": "digest-a",
            "false": "digest-b" if signal else "digest-a",
            "before": 0.10,
            "after": 0.11,
            "delay_1": 1.10 if signal else 0.10,
            "delay_2": 2.10 if signal else 0.11,
            "synthetic_marker_verified": signal,
            "marker_in_control": False,
            "second_statement_trace": signal,
            "isolated_transaction": True,
            "rollback_verified": True,
        })

    return {
        "scope": "SYNTHETIC_FIXTURE",
        "method": method,
        "point": "fixture:/search:query:id",
        "run_id": "before",
        "authorized": True,
        "normal_control_ok": True,
        "signal": signal,
        "alternative_explanation": False,
        "rounds": rounds,
    }


results = []


def check(name, evidence, expected):
    observed = evaluate_fixture(evidence)

    passed = (
        observed["fixture_state"] == expected
        and not observed["real_vulnerability_confirmed"]
    )

    results.append({
        "test": name,
        "expected": expected,
        "observed": observed,
        "passed": passed,
    })

    print(
        "PASS" if passed else "FAIL",
        name,
        observed["fixture_state"],
    )


# Method-specific positive fixtures.

for method in METHODS:
    expected = {
        "error_based": "INDICATOR",
        "out_of_band": "NEEDS_MANUAL",
    }.get(method, "CONFIRMED")

    check(
        method + "_positive",
        fixture(method),
        expected,
    )


# Method-specific negative fixtures.

for method in METHODS:
    expected = (
        "NEEDS_MANUAL"
        if method == "out_of_band"
        else "NO_FINDING"
    )

    check(
        method + "_negative",
        fixture(method, False),
        expected,
    )


# Authorization and provenance.

e = fixture("boolean_based")
e["authorized"] = False
check("missing_authorization", e, "NEEDS_MANUAL")

e = fixture("boolean_based")
e["scope"] = "UNVERIFIED_EXTERNAL"
check("unverified_provenance", e, "NEEDS_MANUAL")


# Repeated evidence and alternative explanations.

e = fixture("boolean_based")
e["rounds"] = e["rounds"][:1]
check("insufficient_repetition", e, "INDICATOR")

e = fixture("boolean_based")
e["rounds"] = [e["rounds"][0]] * 5
check("duplicate_observations", e, "INDICATOR")

e = fixture("boolean_based")
e["alternative_explanation"] = True
check("alternative_explanation", e, "INDICATOR")

e = fixture("boolean_based")
e["rounds"][0]["false"] = "digest-a"
check("unstable_boolean", e, "INDICATOR")


# Timing noise and legitimate latency.

e = fixture("timing_based")
e["rounds"][0]["before"] = 0.90
check("network_jitter", e, "INDICATOR")

e = fixture("timing_based")

for r in e["rounds"]:
    r["delay_2"] = 1.10

check("no_delay_scaling", e, "INDICATOR")


# Method-specific near misses.

e = fixture("union_based")
e["rounds"][0]["marker_in_control"] = True
check("marker_collision", e, "INDICATOR")

e = fixture("stacked_queries")
e["rounds"][0]["rollback_verified"] = False
check("rollback_unverified", e, "INDICATOR")

e = fixture("boolean_based")
e["normal_control_ok"] = False
check("broken_normal_control", e, "NEEDS_MANUAL")


# Remediation controls.

before = fixture("boolean_based")
after = fixture("boolean_based", False)
after["run_id"] = "after"

for r in after["rounds"]:
    r["id"] = "retest-" + r["id"]

remediation_cases = [
    ("valid_fixture_retest", before, after, True),
]

broken = copy.deepcopy(after)
broken["normal_control_ok"] = False

remediation_cases.append(
    ("broken_application", before, broken, False)
)

same_run = copy.deepcopy(after)
same_run["run_id"] = before["run_id"]

remediation_cases.append(
    ("reused_run", before, same_run, False)
)

different_point = copy.deepcopy(after)
different_point["point"] = "another-point"

remediation_cases.append(
    ("different_injection_point",
     before, different_point, False)
)

for name, pre, post, expected in remediation_cases:
    observed = verify_remediation(pre, post)

    passed = (
        observed["fixture_remediation_verified"] == expected
        and not observed["real_remediation_verified"]
    )

    results.append({
        "test": name,
        "expected": expected,
        "observed": observed,
        "passed": passed,
    })

    print("PASS" if passed else "FAIL", name)


# Per-method results.

groups = defaultdict(lambda: {"passed": 0, "total": 0})

for item in results:
    method = item["observed"].get(
        "method", "remediation"
    )
    groups[method]["total"] += 1
    groups[method]["passed"] += int(item["passed"])

passed = sum(r["passed"] for r in results)

summary = {
    "packet": "SQLI_PACKET_3",
    "validation_type": "synthetic_development_fixtures",
    "independently_validated": False,
    "external_requests": 0,
    "real_vulnerabilities_confirmed": 0,
    "tests_passed": passed,
    "tests_total": len(results),
    "failed": len(results) - passed,
    "fixture_state_accuracy": (
        passed / len(results)
    ),
    "per_method": dict(groups),
    "results": results,
}

with open(
    "sqli_packet3_results.json", "w"
) as f:
    json.dump(summary, f, indent=2)

print("\nSQLi PACKET 3 SUMMARY")
print("=" * 40)
print(f"Tests passed: {passed}/{len(results)}")
print(f"Failed: {len(results) - passed}")
print("External requests: 0")
print("Real vulnerabilities confirmed: 0")
print("Independent validation: PENDING")
print("Results: sqli_packet3_results.json")

raise SystemExit(0 if passed == len(results) else 1)
