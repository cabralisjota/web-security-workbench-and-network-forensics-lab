"""Offline SQLi evidence confirmation contracts."""

import hashlib
import json
from statistics import median
from core.sqli.evidence_contract import evidence_problem

METHODS = (
    "error_based",
    "boolean_based",
    "timing_based",
    "union_based",
    "stacked_queries",
    "out_of_band",
)

MIN_ROUNDS = 5


def fingerprint(record):
    encoded = json.dumps(
        record, sort_keys=True, separators=(",", ":")
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def result(evidence, state, reason):
    return {
        "method": evidence.get("method"),
        "point": evidence.get("point"),
        "run_id": evidence.get("run_id"),
        "fixture_state": state,
        "scope": "SYNTHETIC_FIXTURE",
        "reason": reason,
        "evidence_sha256": fingerprint(evidence),
        "real_vulnerability_confirmed": False,
    }


def evaluate_fixture(e):
    def finish(state, reason):
        return result(e, state, reason)

    if not isinstance(e, dict):
        return result(
            {}, "NEEDS_MANUAL", "Malformed evidence"
        )

    problem = evidence_problem(e, MIN_ROUNDS)

    if problem:
        return finish("NEEDS_MANUAL", problem)

    method = e.get("method")

    if e.get("scope") != "SYNTHETIC_FIXTURE":
        return finish(
            "NEEDS_MANUAL",
            "Unsupported evidence provenance"
        )

    if method not in METHODS:
        return finish("NEEDS_MANUAL", "Unknown method")

    if not e.get("authorized"):
        return finish(
            "NEEDS_MANUAL", "Authorization missing"
        )

    if method == "out_of_band":
        return finish(
            "NEEDS_MANUAL",
            "No independently verified callback channel"
        )

    if not e.get("normal_control_ok"):
        return finish(
            "NEEDS_MANUAL", "Normal control failed"
        )

    if not e.get("signal"):
        return finish(
            "NO_FINDING", "No recorded method signal"
        )

    if method == "error_based":
        return finish(
            "INDICATOR",
            "Database errors alone do not confirm SQLi"
        )

    if e.get("alternative_explanation"):
        return finish(
            "INDICATOR",
            "Alternative explanation not excluded"
        )

    rounds = e.get("rounds", [])
    ids = [r.get("id") for r in rounds]

    if (
        len(rounds) < MIN_ROUNDS
        or None in ids
        or len(ids) != len(set(ids))
    ):
        return finish(
            "INDICATOR",
            "Insufficient distinct observations"
        )

    if not all(r.get("control_ok") for r in rounds):
        return finish(
            "INDICATOR", "Matched controls failed"
        )

    if method == "boolean_based":
        baseline = {r.get("baseline") for r in rounds}
        true_vals = {r.get("true") for r in rounds}
        false_vals = {r.get("false") for r in rounds}

        passed = (
            len(baseline) == 1
            and None not in baseline
            and baseline == true_vals
            and len(false_vals) == 1
            and None not in false_vals
            and baseline != false_vals
        )

        return finish(
            "CONFIRMED" if passed else "INDICATOR",
            "Boolean differential fixture evaluation"
        )

    if method == "timing_based":
        try:
            before = [float(r["before"]) for r in rounds]
            after = [float(r["after"]) for r in rounds]

            import math
            if not all(
                math.isfinite(v) and v >= 0
                for v in before + after
            ):
                raise ValueError("Invalid duration")

            small = []
            large = []

            for r in rounds:
                base = (
                    float(r["before"])
                    + float(r["after"])
                ) / 2

                small.append(float(r["delay_1"]) - base)
                large.append(float(r["delay_2"]) - base)

            if not all(
                math.isfinite(v) for v in small + large
            ):
                raise ValueError("Invalid differential")

        except (KeyError, ValueError, TypeError):
            return finish(
                "NEEDS_MANUAL", "Invalid timing evidence"
            )

        controls = before + after
        jitter = max(controls) - min(controls)

        passed = (
            jitter <= 0.15
            and all(0.8 <= d <= 1.2 for d in small)
            and all(1.6 <= d <= 2.4 for d in large)
            and 1.7 <= median(large) / median(small) <= 2.3
        )

        return finish(
            "CONFIRMED" if passed else "INDICATOR",
            "Paired timing and delay-scaling fixture"
        )

    if method == "union_based":
        passed = all(
            r.get("synthetic_marker_verified") is True
            and r.get("marker_in_control") is False
            for r in rounds
        )

        return finish(
            "CONFIRMED" if passed else "INDICATOR",
            "Synthetic marker and control evaluation"
        )

    if method == "stacked_queries":
        passed = all(
            r.get("second_statement_trace") is True
            and r.get("isolated_transaction") is True
            and r.get("rollback_verified") is True
            for r in rounds
        )

        return finish(
            "CONFIRMED" if passed else "INDICATOR",
            "Simulated transaction trace evaluation"
        )

    return finish("NEEDS_MANUAL", "Unsupported evidence")


def verify_remediation(before, after):
    """Fixture-level remediation verification only."""

    original = evaluate_fixture(before)
    retest = evaluate_fixture(after)

    passed = (
        original["fixture_state"] == "CONFIRMED"
        and retest["fixture_state"] == "NO_FINDING"
        and before.get("method") == after.get("method")
        and bool(before.get("point"))
        and before.get("point") == after.get("point")
        and bool(before.get("run_id"))
        and bool(after.get("run_id"))
        and before.get("run_id") != after.get("run_id")
        and after.get("normal_control_ok") is True
        and not (
            {r["id"] for r in before["rounds"]}
            & {r["id"] for r in after["rounds"]}
        )
    )

    return {
        "fixture_remediation_verified": passed,
        "real_remediation_verified": False,
        "before": original,
        "after": retest,
    }
