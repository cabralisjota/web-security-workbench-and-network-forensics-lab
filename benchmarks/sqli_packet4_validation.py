import copy
import json
import random
from collections import defaultdict

from core.sqli.confirmation import (
    METHODS,
    evaluate_fixture,
    verify_remediation,
)

SEED = 904731
rng = random.Random(SEED)
results = []


def make_fixture(method, case, index):
    positive = case == "positive"
    noisy = case == "near_miss"

    rounds = []

    for i in range(5):
        base = rng.uniform(0.08, 0.14)

        rounds.append({
            "id": f"{index}-{i}",
            "control_ok": True,
            "baseline": "a",
            "true": "a",
            "false": "b" if positive else "a",
            "before": base,
            "after": base + rng.uniform(0, 0.02),
            "delay_1": base + (
                rng.uniform(0.95, 1.05)
                if positive else 0.02
            ),
            "delay_2": base + (
                rng.uniform(1.95, 2.05)
                if positive else 0.02
            ),
            "synthetic_marker_verified": positive,
            "marker_in_control": noisy,
            "second_statement_trace": positive,
            "isolated_transaction": True,
            "rollback_verified": True,
        })

    return {
        "scope": "SYNTHETIC_FIXTURE",
        "method": method,
        "point": "fixture:/search:query:id",
        "run_id": f"validation-{index}",
        "authorized": True,
        "normal_control_ok": True,
        "signal": positive or noisy,
        "alternative_explanation": noisy,
        "rounds": rounds,
    }


def check(name, evidence, expected, truth=None):
    try:
        response = evaluate_fixture(evidence)
        actual = response["fixture_state"]
        real_confirmed = response.get(
            "real_vulnerability_confirmed", False
        )

    except Exception as exc:
        actual = "EXCEPTION"
        real_confirmed = False

    results.append({
        "name": name,
        "method": evidence.get("method"),
        "expected": expected,
        "actual": actual,
        "ground_truth": truth,
        "passed": actual == expected,
        "unsupported_confirmation": bool(
            real_confirmed
            or (
                actual == "CONFIRMED"
                and expected != "CONFIRMED"
            )
        ),
    })


# 360 generated validation cases.

index = 0

for method in METHODS:
    for case in (
        "positive",
        "negative",
        "near_miss",
    ):
        for repetition in range(20):

            evidence = make_fixture(
                method, case, index
            )

            if method == "out_of_band":
                expected = "NEEDS_MANUAL"

            elif case == "negative":
                expected = "NO_FINDING"

            elif (
                method == "error_based"
                or case == "near_miss"
            ):
                expected = "INDICATOR"

            else:
                expected = "CONFIRMED"

            check(
                f"{method}_{case}_{repetition}",
                evidence,
                expected,
                case == "positive",
            )

            index += 1


# Boundary and malformed-evidence tests.

base = make_fixture(
    "boolean_based", "positive", 1000
)

boundary_cases = [
    (
        "invalid_authorization_type",
        {"authorized": "false"},
    ),
    (
        "invalid_control_type",
        {"normal_control_ok": "false"},
    ),
    (
        "missing_rounds",
        {"rounds": None},
    ),
    (
        "malformed_rounds",
        {"rounds": [None] * 5},
    ),
    (
        "missing_injection_point",
        {"point": ""},
    ),
    (
        "missing_run_id",
        {"run_id": ""},
    ),
    (
        "invalid_signal_type",
        {"signal": "false"},
    ),
    (
        "insufficient_negative_evidence",
        {"signal": False, "rounds": []},
    ),
]

for name, changes in boundary_cases:
    evidence = copy.deepcopy(base)
    evidence.update(changes)

    check(
        name,
        evidence,
        "NEEDS_MANUAL",
    )


# Remediation verification challenge.

before = make_fixture(
    "boolean_based", "positive", 2000
)

after = make_fixture(
    "boolean_based", "negative", 2001
)

remediation_results = []

for name, changes, expected in [
    ("valid_retest", {}, True),
    ("missing_retest_evidence",
        {"rounds": []}, False),
    ("broken_application",
        {"normal_control_ok": False}, False),
    ("reused_run",
        {"run_id": before["run_id"]}, False),
    ("different_point",
        {"point": "different"}, False),
]:

    candidate = copy.deepcopy(after)
    candidate.update(changes)

    try:
        observed = verify_remediation(
            before, candidate
        )["fixture_remediation_verified"]

    except Exception:
        observed = "EXCEPTION"

    remediation_results.append({
        "name": name,
        "expected": expected,
        "actual": observed,
        "passed": observed == expected,
    })


def ratio(a, b):
    return round(a / b, 4) if b else None


# Per-method metrics.

metrics = {}

for method in METHODS:

    rows = [
        r for r in results
        if r["method"] == method
        and r["ground_truth"] is not None
    ]

    tp = fp = tn = fn = abstentions = 0
    confirmation_fp = 0

    for row in rows:

        actual = row["actual"]
        truth = row["ground_truth"]

        if actual in (
            "NEEDS_MANUAL", "EXCEPTION"
        ):
            abstentions += 1
            continue

        alert = actual in (
            "INDICATOR", "CONFIRMED"
        )

        if truth and alert:
            tp += 1
        elif truth and not alert:
            fn += 1
        elif not truth and alert:
            fp += 1
        else:
            tn += 1

        if not truth and actual == "CONFIRMED":
            confirmation_fp += 1

    metrics[method] = {
        "cases": len(rows),
        "state_accuracy": ratio(
            sum(r["passed"] for r in rows),
            len(rows),
        ),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(
            2 * tp, 2 * tp + fp + fn
        ),
        "false_positive_rate": ratio(
            fp, fp + tn
        ),
        "confirmation_false_positives":
            confirmation_fp,
        "coverage": ratio(
            len(rows) - abstentions,
            len(rows),
        ),
        "abstentions": abstentions,
    }


summary = {
    "packet": "SQLI_PACKET_4_VALIDATION",
    "seed": SEED,
    "validation_type": "synthetic_stress_test",
    "independently_validated": False,
    "generated_cases": 360,
    "boundary_cases": len(boundary_cases),
    "remediation_cases":
        len(remediation_results),
    "state_tests_passed":
        sum(r["passed"] for r in results),
    "state_tests_total": len(results),
    "unsupported_confirmations": sum(
        r["unsupported_confirmation"]
        for r in results
    ),
    "external_requests": 0,
    "per_method": metrics,
    "failed_cases": [
        r for r in results if not r["passed"]
    ],
    "remediation_results": remediation_results,
    "results": results,
}

with open(
    "sqli_packet4_validation.json", "w"
) as f:
    json.dump(summary, f, indent=2)

print("\nSQLi PACKET 4 VALIDATION")
print("=" * 45)

for method, data in metrics.items():
    print("\n" + method.upper())

    for key, value in data.items():
        print(f"  {key}: {value}")

print("\nBOUNDARY FAILURES")

for row in summary["failed_cases"]:
    print(
        row["name"],
        "expected:", row["expected"],
        "actual:", row["actual"],
    )

print("\nREMEDIATION TESTS")

for row in remediation_results:
    print(
        "PASS" if row["passed"] else "FAIL",
        row["name"],
    )

print("\nFINAL SUMMARY")
print("Generated cases: 360")
print("Boundary cases: 8")
print("Remediation cases: 5")
print(
    "State tests:",
    summary["state_tests_passed"],
    "/",
    summary["state_tests_total"],
)
print(
    "Unsupported confirmations:",
    summary["unsupported_confirmations"],
)
print("External requests: 0")
print("Independent validation: PENDING")
print("Results: sqli_packet4_validation.json")
