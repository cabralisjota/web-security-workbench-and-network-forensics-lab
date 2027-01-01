"""Strict validation of synthetic SQLi evidence."""

import math


def valid_identifier(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
    )


def valid_duration(value):
    if type(value) not in (int, float):
        return False

    try:
        return math.isfinite(value) and value >= 0
    except (ValueError, OverflowError):
        return False


def evidence_problem(e, min_rounds=5):

    if not isinstance(e, dict):
        return "Evidence must be a dictionary"

    if e.get("scope") != "SYNTHETIC_FIXTURE":
        return "Unsupported evidence provenance"

    for field in (
        "authorized",
        "normal_control_ok",
        "signal",
        "alternative_explanation",
    ):
        if type(e.get(field)) is not bool:
            return f"Invalid Boolean field: {field}"

    for field in ("point", "run_id"):
        if not valid_identifier(e.get(field)):
            return f"Missing identifier: {field}"

    rounds = e.get("rounds")

    if not isinstance(rounds, list):
        return "Observations must be a list"

    for r in rounds:

        if not isinstance(r, dict):
            return "Malformed observation"

        if not valid_identifier(r.get("id")):
            return "Invalid observation identifier"

        if type(r.get("control_ok")) is not bool:
            return "Invalid observation control"

    method = e.get("method")

    for r in rounds:

        if method == "boolean_based":
            for field in ("baseline", "true", "false"):
                if not valid_identifier(r.get(field)):
                    return "Invalid response fingerprint"

        elif method == "timing_based":
            for field in (
                "before",
                "after",
                "delay_1",
                "delay_2",
            ):
                if not valid_duration(r.get(field)):
                    return "Invalid duration"

        elif method == "union_based":
            for field in (
                "synthetic_marker_verified",
                "marker_in_control",
            ):
                if type(r.get(field)) is not bool:
                    return "Invalid marker evidence"

        elif method == "stacked_queries":
            for field in (
                "second_statement_trace",
                "isolated_transaction",
                "rollback_verified",
            ):
                if type(r.get(field)) is not bool:
                    return "Invalid transaction evidence"

    # Negative observations require their own evidence.

    if not e["signal"]:

        if len(rounds) < min_rounds:
            return "Insufficient negative observations"

        ids = [r["id"] for r in rounds]

        if len(ids) != len(set(ids)):
            return "Duplicate negative observations"

        if not all(
            r["control_ok"] is True for r in rounds
        ):
            return "Negative controls failed"

        if e["alternative_explanation"]:
            return "Negative result remains ambiguous"

        if method == "boolean_based":

            if not all(
                r["baseline"] == r["true"] == r["false"]
                for r in rounds
            ):
                return "Negative signal contradicts responses"

            if len({
                r["baseline"] for r in rounds
            }) != 1:
                return "Unstable negative baseline"

        elif method == "timing_based":

            controls = []

            for r in rounds:
                controls.extend([
                    r["before"], r["after"]
                ])

                baseline = (
                    r["before"] + r["after"]
                ) / 2

                if (
                    abs(r["delay_1"] - baseline) > 0.15
                    or abs(r["delay_2"] - baseline) > 0.15
                ):
                    return "Negative timing contradiction"

            if max(controls) - min(controls) > 0.15:
                return "Unstable timing controls"

        elif method == "union_based":

            if any(
                r["synthetic_marker_verified"]
                or r["marker_in_control"]
                for r in rounds
            ):
                return "Negative marker contradiction"

        elif method == "stacked_queries":

            if any(
                r["second_statement_trace"]
                or not r["isolated_transaction"]
                or not r["rollback_verified"]
                for r in rounds
            ):
                return "Negative transaction contradiction"

    return None
