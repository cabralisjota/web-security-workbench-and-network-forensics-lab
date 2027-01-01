"""Workbench 6.3B detection benchmark."""

import json
import hashlib
from collections import Counter, defaultdict

SCHEMA_VERSION = "1.0"

STATES = {
    "NO_FINDING",
    "OBSERVED",
    "INDICATOR",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "NEEDS_MANUAL"
}

POSITIVE_STATES = {
    "OBSERVED",
    "INDICATOR",
    "CONFIRMED"
}

THRESHOLDS = {
    "precision": 0.95,
    "recall": 0.95,
    "f1": 0.95,
    "coverage": 0.95,
    "fpr_max": 0.05,
    "youden": 0.90,
    "state_accuracy": 0.95,
    "paired_accuracy": 0.95,
    "method_accuracy": 0.95,
    "min_positive": 20,
    "min_negative": 20,
    "min_pairs": 10
}


def ratio(a, b):
    return a / b if b else None


def fingerprint(data):
    raw = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode()

    return hashlib.sha256(raw).hexdigest()


def validate_dataset(dataset):

    if dataset.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported dataset schema")

    cases = dataset.get("cases")

    if not isinstance(cases, list) or not cases:
        raise ValueError("Empty benchmark")

    seen = set()
    pairs = defaultdict(list)

    for case in cases:

        required = (
            "case_id",
            "module",
            "vulnerability_class",
            "condition_id",
            "expected_state",
            "confirmation_method",
            "ground_truth_source",
            "case_type",
            "split"
        )

        for key in required:
            value = case.get(key)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Missing or invalid field: {key}"
                )

        cid = case["case_id"]

        if cid in seen:
            raise ValueError("Duplicate case ID")

        seen.add(cid)

        if type(case.get("vulnerable")) is not bool:
            raise ValueError("Invalid ground-truth label")

        if type(case.get("automatable")) is not bool:
            raise ValueError("Invalid applicability label")

        if case["expected_state"] not in STATES:
            raise ValueError("Invalid expected state")

        if case["split"] not in {
            "development", "screening", "holdout"
        }:
            raise ValueError("Invalid dataset split")

        if case["case_type"] not in {
            "vulnerable", "near_miss",
            "benign", "manual"
        }:
            raise ValueError("Invalid case type")

        if not case["automatable"]:
            if case["expected_state"] != "NEEDS_MANUAL":
                raise ValueError("Invalid manual case")

        elif case["vulnerable"]:
            if case["expected_state"] not in POSITIVE_STATES:
                raise ValueError("Invalid positive state")

        elif case["expected_state"] not in {
            "NO_FINDING", "FALSE_POSITIVE"
        }:
            raise ValueError("Invalid negative state")

        if case["case_type"] == "near_miss":
            if case["vulnerable"]:
                raise ValueError("Near-miss must be negative")

            if not case.get("pair_id"):
                raise ValueError("Near-miss requires pair")

        if case["case_type"] == "vulnerable":
            if not case["vulnerable"]:
                raise ValueError("Invalid vulnerable case")

        if case.get("pair_id"):
            pairs[case["pair_id"]].append(case)

    for pair_id, members in pairs.items():

        if len(members) != 2:
            raise ValueError(
                f"Incomplete pair: {pair_id}"
            )

        if {c["vulnerable"] for c in members} != {
            True, False
        }:
            raise ValueError("Invalid pair labels")

        if {c["case_type"] for c in members} != {
            "vulnerable", "near_miss"
        }:
            raise ValueError("Invalid pair types")

        for key in (
            "module",
            "vulnerability_class",
            "condition_id",
            "split"
        ):
            if len({c[key] for c in members}) != 1:
                raise ValueError("Pair mismatch")

        if not all(c["automatable"] for c in members):
            raise ValueError("Manual case in pair")

    return cases


def confusion(rows, strict=True):

    counts = Counter({
        "tp": 0,
        "tn": 0,
        "fp": 0,
        "fn": 0,
        "abstain_positive": 0,
        "abstain_negative": 0,
        "wrong_class": 0
    })

    for case, pred in rows:

        actual = case["vulnerable"]
        state = pred["state"]

        if state == "NEEDS_MANUAL":

            key = (
                "abstain_positive"
                if actual
                else "abstain_negative"
            )

            counts[key] += 1
            continue

        positive = state in POSITIVE_STATES

        correct_class = (
            pred.get("vulnerability_class")
            == case["vulnerability_class"]
        )

        correct_condition = (
            pred.get("condition_id")
            == case["condition_id"]
        )

        matched = correct_condition and (
            correct_class or not strict
        )

        if actual and positive and not matched:

            counts["wrong_class"] += 1
            counts["fn"] += 1

        elif actual and positive:
            counts["tp"] += 1

        elif actual:
            counts["fn"] += 1

        elif positive:
            counts["fp"] += 1

        else:
            counts["tn"] += 1

    tp = counts["tp"]
    tn = counts["tn"]
    fp = counts["fp"]
    fn = counts["fn"]

    ap = counts["abstain_positive"]
    an = counts["abstain_negative"]

    positives = sum(
        c["vulnerable"] for c, _ in rows
    )

    negatives = len(rows) - positives

    negative_alerts = sum(
        not c["vulnerable"]
        and p["state"] in POSITIVE_STATES
        for c, p in rows
    )

    incorrect_claims = (
        fp + counts["wrong_class"]
    )

    precision = ratio(
        tp,
        tp + incorrect_claims
    )
    recall = ratio(tp, positives)
    specificity = ratio(tn, negatives)
    fpr = ratio(negative_alerts, negatives)

    f1 = ratio(
        2 * tp,
        2 * tp + incorrect_claims + fn + ap
    )

    return {
        **dict(counts),
        "cases": len(rows),
        "positive_support": positives,
        "negative_support": negatives,
        "accuracy": ratio(tp + tn, len(rows)),
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "fpr": fpr,

        "fpr_covered": ratio(
            negative_alerts,
            negatives - an
        ),

        "incorrect_positive_claims":
            incorrect_claims,
        "f1": f1,
        "coverage": ratio(
            len(rows) - ap - an,
            len(rows)
        ),
        "youden": (
            recall - fpr
            if recall is not None and fpr is not None
            else None
        )
    }


def state_correct(case, pred):

    if pred["state"] != case["expected_state"]:
        return False

    if (
        pred.get("confirmation_method")
        != case["confirmation_method"]
    ):
        return False

    if pred["state"] in POSITIVE_STATES:

        return (
            pred.get("vulnerability_class")
            == case["vulnerability_class"]

            and pred.get("condition_id")
            == case["condition_id"]

            and pred.get("confirmation_method")
            == case["confirmation_method"]
        )

    return True


def summarize(rows):

    automatic = [
        (c, p) for c, p in rows
        if c["automatable"]
    ]

    manual = [
        (c, p) for c, p in rows
        if not c["automatable"]
    ]

    result = confusion(automatic)

    result["lenient"] = confusion(
        automatic, strict=False
    )

    result["state_accuracy"] = ratio(
        sum(state_correct(c, p) for c, p in rows),
        len(rows)
    )

    result["manual_cases"] = len(manual)

    result["method_accuracy"] = ratio(
        sum(
            p.get("confirmation_method")
            == c["confirmation_method"]
            for c, p in rows
        ),
        len(rows)
    )

    result["manual_accuracy"] = ratio(
        sum(state_correct(c, p) for c, p in manual),
        len(manual)
    )

    result["unsupported_confirmations"] = sum(
        p["state"] == "CONFIRMED"
        and not state_correct(c, p)
        for c, p in rows
    )

    near = [
        (c, p) for c, p in automatic
        if c["case_type"] == "near_miss"
    ]

    result["near_miss_fpr"] = ratio(
        sum(
            p["state"] in POSITIVE_STATES
            for c, p in near
        ),
        len(near)
    )

    result["near_miss_abstentions"] = sum(
        p["state"] == "NEEDS_MANUAL"
        for c, p in near
    )

    result["near_miss_fpr_covered"] = ratio(
        sum(
            p["state"] in POSITIVE_STATES
            for c, p in near
        ),
        len(near) - result["near_miss_abstentions"]
    )

    pairs = defaultdict(list)

    for c, p in rows:
        if c.get("pair_id"):
            pairs[c["pair_id"]].append(
                state_correct(c, p)
            )

    result["pair_count"] = len(pairs)

    result["paired_accuracy"] = ratio(
        sum(
            len(values) == 2 and all(values)
            for values in pairs.values()
        ),
        len(pairs)
    )

    positives = result["positive_support"]
    negatives = result["negative_support"]

    result["majority_baseline_accuracy"] = ratio(
        max(positives, negatives),
        positives + negatives
    )

    return result


def acceptance(metrics):

    failures = []

    if metrics["cases"] == 0:

        passed = (
            metrics["manual_cases"] > 0
            and metrics["manual_accuracy"] == 1.0
            and metrics["unsupported_confirmations"] == 0
        )

        return {
            "thresholds_passed": passed,
            "manual_only": True,
            "failures": (
                []
                if passed
                else ["Manual routing failure"]
            )
        }

    for field, threshold in (
        ("positive_support", "min_positive"),
        ("negative_support", "min_negative"),
        ("pair_count", "min_pairs")
    ):

        if metrics[field] < THRESHOLDS[threshold]:

            failures.append(
                field + ": insufficient sample"
            )

    for name in (
        "precision",
        "recall",
        "f1",
        "coverage",
        "youden",
        "state_accuracy",
        "method_accuracy",
        "paired_accuracy"
    ):

        value = metrics[name]

        if value is None:
            failures.append(name + ": undefined")

        elif value < THRESHOLDS[name]:
            failures.append(name + ": below target")

    for name in (
        "fpr",
        "fpr_covered",
        "near_miss_fpr",
        "near_miss_fpr_covered"
    ):

        value = metrics[name]

        if value is None or value > THRESHOLDS["fpr_max"]:
            failures.append(name + ": failed")

    if metrics["unsupported_confirmations"]:
        failures.append("Unsupported confirmation")

    if metrics["manual_accuracy"] not in (None, 1.0):
        failures.append("Incorrect manual classification")

    return {
        "thresholds_passed": not failures,
        "manual_only": False,
        "failures": failures
    }


def evaluate(dataset, predictions):

    cases = validate_dataset(dataset)

    expected_ids = {
        c["case_id"] for c in cases
    }

    if set(predictions) != expected_ids:
        raise ValueError(
            "Missing or unexpected prediction IDs"
        )

    rows = []

    for case in cases:

        pred = predictions[case["case_id"]]

        if pred.get("state") not in STATES:
            raise ValueError("Invalid prediction state")

        rows.append((case, pred))

    groups = defaultdict(list)

    for case, pred in rows:

        key = (
            case["split"],
            case["module"],
            case["vulnerability_class"]
        )

        groups[key].append((case, pred))

    per_class = {}

    for key, members in sorted(groups.items()):

        metrics = summarize(members)

        metrics["acceptance"] = acceptance(metrics)

        per_class[" / ".join(key)] = metrics

    scores = [
        m["f1"]
        for m in per_class.values()
        if not m["acceptance"]["manual_only"]
    ]

    macro_f1 = (
        sum(scores) / len(scores)
        if scores and all(s is not None for s in scores)
        else None
    )

    pooled = summarize(rows)

    passed = (
        macro_f1 is not None
        and macro_f1 >= THRESHOLDS["f1"]
        and all(
            m["acceptance"]["thresholds_passed"]
            for m in per_class.values()
        )
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "dataset_sha256": fingerprint(dataset),
        "predictions_sha256": fingerprint(predictions),
        "pooled": pooled,
        "macro_f1": macro_f1,
        "per_class": per_class,
        "thresholds": THRESHOLDS,
        "numerical_thresholds_passed": passed,
        "portfolio_certified": False,
        "limitations": [
            "Numerical thresholds are not certification",
            "Ground-truth provenance requires review",
            "Evidence references require verification",
            "Holdout independence not yet established",
            "Minimum sample count is not statistical certification",
            "Independent confidence intervals remain pending"
        ]
    }
