import json
import statistics

from core.sql_error_indicator import detect
from labs.sqli_methods_lab import ControlledLab


def result(method, state, reason, **metrics):

    return {
        "method": method,
        "state": state,
        "reason": reason,
        "vulnerability_confirmed": False,
        **metrics
    }


def error_based(lab):

    baseline = lab.observe("baseline")
    candidate = lab.observe("error")

    before = detect(
        json.dumps(baseline["body"]).encode(),
        "application/json",
        baseline["status"]
    )

    after = detect(
        json.dumps(candidate["body"]).encode(),
        "application/json",
        candidate["status"]
    )

    if (
        before["state"] == "NO_FINDING"
        and after["state"] == "INDICATOR"
    ):
        return result(
            "error", "INDICATOR",
            "New database diagnostic observed",
            families=after["families"]
        )

    if (
        baseline["status"] == 429
        or candidate["status"] == 429
        or before["state"] == "NEEDS_MANUAL"
        or after["state"] == "NEEDS_MANUAL"
    ):
        return result(
            "error", "NEEDS_MANUAL",
            "Insufficient response evidence"
        )

    return result(
        "error", "NO_FINDING",
        "No diagnostic differential"
    )


def boolean_based(lab):

    baselines = []
    true_counts = []
    false_counts = []

    for trial in range(3):

        baseline = lab.observe("baseline")

        order = (
            ("true", "false")
            if trial % 2 == 0
            else ("false", "true")
        )

        pair = {
            name: lab.observe(name)
            for name in order
        }

        observations = [
            baseline,
            pair["true"],
            pair["false"]
        ]

        if any(
            item["status"] != 200
            or "count" not in item["body"]
            for item in observations
        ):
            return result(
                "boolean", "NEEDS_MANUAL",
                "Incomplete or rate-limited trials"
            )

        baselines.append(
            baseline["body"]["count"]
        )

        true_counts.append(
            pair["true"]["body"]["count"]
        )

        false_counts.append(
            pair["false"]["body"]["count"]
        )

    stable = (
        len(set(baselines)) == 1
        and len(set(true_counts)) == 1
        and len(set(false_counts)) == 1
    )

    differential = all(
        a != b
        for a, b in zip(true_counts, false_counts)
    )

    baseline_match = true_counts == baselines

    if stable and differential and baseline_match:
        return result(
            "boolean", "INDICATOR",
            "Reproducible controlled differential",
            paired_trials=3,
            stable=True
        )

    if not stable or differential:
        return result(
            "boolean", "NEEDS_MANUAL",
            "Inconsistent differential",
            stable=stable
        )

    return result(
        "boolean", "NO_FINDING",
        "No condition-dependent differential",
        stable=stable
    )


def timing_based(lab):

    controls = []
    differences = {"low": [], "high": []}

    for level in ("low", "high"):

        for trial in range(3):

            candidate = "delay_" + level

            order = (
                ("delay_control", candidate)
                if trial % 2 == 0
                else (candidate, "delay_control")
            )

            pair = {
                name: lab.observe(name)
                for name in order
            }

            control = pair["delay_control"]
            delayed = pair[candidate]

            if (
                control["status"] != 200
                or delayed["status"] != 200
                or "count" not in control["body"]
                or "count" not in delayed["body"]
                or control["body"]["count"]
                != delayed["body"]["count"]
            ):
                return result(
                    "timing", "NEEDS_MANUAL",
                    "Unmatched or unavailable controls"
                )

            controls.append(control["elapsed"])

            differences[level].append(
                delayed["elapsed"] - control["elapsed"]
            )

    low = statistics.median(differences["low"])
    high = statistics.median(differences["high"])

    spread = max(controls) - min(controls)

    metrics = {
        "low_difference_ms": round(low * 1000, 2),
        "high_difference_ms": round(high * 1000, 2),
        "control_spread_ms": round(spread * 1000, 2),
        "paired_trials": 6
    }

    if spread > 0.030:
        return result(
            "timing", "NEEDS_MANUAL",
            "Unstable timing baseline", **metrics
        )

    scaled = (
        low >= 0.020
        and high >= 0.050
        and high - low >= 0.025
        and min(differences["low"]) >= 0.015
        and min(differences["high"]) >= 0.040
    )

    if scaled:
        return result(
            "timing", "INDICATOR",
            "Reproducible scaled timing differential",
            **metrics
        )

    if max(abs(low), abs(high)) >= 0.020:
        return result(
            "timing", "NEEDS_MANUAL",
            "Ambiguous timing difference", **metrics
        )

    return result(
        "timing", "NO_FINDING",
        "No reproducible scaled timing difference",
        **metrics
    )


METHODS = {
    "error": error_based,
    "boolean": boolean_based,
    "timing": timing_based
}


def assess_lab(lab, method):

    if not isinstance(lab, ControlledLab):
        raise ValueError("Only controlled local labs enabled")

    if method not in METHODS:
        raise ValueError("Unknown assessment method")

    return METHODS[method](lab)
