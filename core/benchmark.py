"""Workbench detection accuracy benchmark v1.0.

Offline evaluation only.
No network requests or assessment execution.
"""

import argparse
import hashlib
import json
import re

from collections import Counter, defaultdict
from pathlib import Path


VERSION = "1.0"

POSITIVE_STATES = {
    "OBSERVED",
    "INDICATOR",
    "CONFIRMED"
}

NEGATIVE_STATES = {
    "NO_FINDING",
    "FALSE_POSITIVE"
}

STATES = (
    POSITIVE_STATES
    | NEGATIVE_STATES
    | {"NEEDS_MANUAL"}
)

EXPECTED_DECISION = {
    **{
        state: "POSITIVE"
        for state in POSITIVE_STATES
    },
    **{
        state: "NEGATIVE"
        for state in NEGATIVE_STATES
    },
    "NEEDS_MANUAL": "ABSTAIN"
}

SPLITS = {
    "VALIDATOR_FIXTURE",
    "DEVELOPMENT",
    "PUBLIC_BENCHMARK",
    "HOLDOUT"
}

THRESHOLDS = {
    "precision": 0.95,
    "recall": 0.95,
    "f1": 0.95,
    "coverage": 0.95,
    "fpr_max": 0.05,
    "youden": 0.90,
    "state_agreement": 0.95,
    "method_agreement": 0.95,
    "pair_accuracy": 0.95,
    "decoy_fpr_max": 0.05,
    "min_positive": 20,
    "min_negative": 20,
    "min_pairs": 10
}


class BenchmarkError(ValueError):
    pass


def require(condition, message):

    if not condition:
        raise BenchmarkError(message)


def nonempty(value):

    return (
        isinstance(value, str)
        and bool(value.strip())
    )


def fingerprint(value):

    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    ).encode("utf-8")

    return hashlib.sha256(
        canonical
    ).hexdigest()


def valid_sha256(value):

    return (
        isinstance(value, str)
        and re.fullmatch(
            r"[a-f0-9]{64}", value
        ) is not None
    )


def valid_cwe(value):

    return (
        isinstance(value, str)
        and re.fullmatch(
            r"CWE-[1-9][0-9]*", value
        ) is not None
    )


def ratio(numerator, denominator):

    if denominator == 0:
        return None

    return numerator / denominator


def harmonic(precision, recall):

    if precision is None or recall is None:
        return None

    if precision + recall == 0:
        return 0.0

    return (
        2 * precision * recall
        / (precision + recall)
    )


def mean(values):

    if not values or any(
        value is None
        for value in values
    ):
        return None

    return sum(values) / len(values)


def at_least(value, threshold):

    return (
        value is not None
        and value + 1e-12 >= threshold
    )


def at_most(value, threshold):

    return (
        value is not None
        and value <= threshold + 1e-12
    )


# ==========================================
# GROUND-TRUTH VALIDATION
# ==========================================

def validate_dataset(dataset):

    require(
        isinstance(dataset, dict),
        "Dataset must be an object"
    )

    require(
        dataset.get("schema_version") == VERSION,
        "Unsupported dataset schema"
    )

    for key in (
        "dataset_id",
        "dataset_version",
        "module_id"
    ):

        require(
            nonempty(dataset.get(key)),
            "Missing dataset field: " + key
        )

    require(
        dataset.get("split") in SPLITS,
        "Invalid dataset split"
    )

    classes = dataset.get("classes")

    require(
        isinstance(classes, dict)
        and bool(classes),
        "Declared classes required"
    )

    for class_id, definition in classes.items():

        require(
            nonempty(class_id)
            and isinstance(definition, dict),
            "Invalid class declaration"
        )

        require(
            valid_cwe(definition.get("cwe")),
            "Invalid class CWE"
        )

        require(
            nonempty(definition.get("condition")),
            "Class condition definition required"
        )

    cases = dataset.get("cases")

    require(
        isinstance(cases, list)
        and bool(cases),
        "Ground-truth cases required"
    )

    ids = set()
    seen_classes = set()
    pairs = defaultdict(list)

    for case in cases:

        require(
            isinstance(case, dict),
            "Invalid case"
        )

        for key in (
            "case_id",
            "class_id",
            "target_group",
            "confirmation_method",
            "ground_truth_source"
        ):

            require(
                nonempty(case.get(key)),
                "Missing case field: " + key
            )

        case_id = case["case_id"]
        class_id = case["class_id"]

        require(
            case_id not in ids,
            "Duplicate case ID"
        )

        ids.add(case_id)

        require(
            class_id in classes,
            "Undeclared vulnerability class"
        )

        seen_classes.add(class_id)

        require(
            valid_sha256(
                case.get("ground_truth_sha256")
            ),
            "Invalid ground-truth fingerprint"
        )

        require(
            "condition_present" in case,
            "Missing ground-truth condition"
        )

        label = case["condition_present"]
        state = case.get("expected_state")
        applicable = case.get("applicability")

        require(
            type(label) is bool or label is None,
            "Invalid ground-truth label"
        )

        require(
            state in STATES,
            "Invalid expected state"
        )

        require(
            applicable in (
                "AUTOMATED",
                "MANUAL"
            ),
            "Invalid applicability"
        )

        if applicable == "AUTOMATED":

            require(
                type(label) is bool,
                "Automated case requires known label"
            )

            if label:

                require(
                    state in POSITIVE_STATES,
                    "Positive label/state contradiction"
                )

            else:

                require(
                    state in NEGATIVE_STATES,
                    "Negative label/state contradiction"
                )

        else:

            require(
                state == "NEEDS_MANUAL",
                "Manual case requires manual state"
            )

        pair_id = case.get("pair_id")

        if pair_id is not None:

            require(
                nonempty(pair_id),
                "Invalid pair ID"
            )

            require(
                applicable == "AUTOMATED",
                "Manual case cannot be a detector pair"
            )

            pairs[pair_id].append(case)

    require(
        seen_classes == set(classes),
        "Declared class missing from dataset"
    )

    for pair_id, members in pairs.items():

        require(
            len(members) == 2,
            "Pair must contain exactly two cases"
        )

        require(
            {
                case["condition_present"]
                for case in members
            } == {True, False},
            "Pair requires vulnerable and safe twin"
        )

        require(
            len({
                case["class_id"]
                for case in members
            }) == 1,
            "Pair class mismatch"
        )

        require(
            len({
                case["target_group"]
                for case in members
            }) == 1,
            "Pair target group mismatch"
        )

    return {
        "case_count": len(cases),
        "class_count": len(classes),
        "pair_count": len(pairs),
        "dataset_sha256": fingerprint(dataset)
    }


# ==========================================
# PREDICTION VALIDATION
# ==========================================

def validate_predictions(dataset, predictions):

    require(
        isinstance(predictions, dict),
        "Predictions must be an object"
    )

    require(
        predictions.get("schema_version") == VERSION,
        "Unsupported prediction schema"
    )

    require(
        predictions.get("dataset_sha256")
        == fingerprint(dataset),
        "Prediction dataset fingerprint mismatch"
    )

    require(
        predictions.get("module_id")
        == dataset["module_id"],
        "Prediction module mismatch"
    )

    require(
        nonempty(
            predictions.get("module_version")
        ),
        "Module version required"
    )

    records = predictions.get("predictions")

    require(
        isinstance(records, list),
        "Prediction records required"
    )

    index = {}

    for record in records:

        require(
            isinstance(record, dict),
            "Invalid prediction record"
        )

        case_id = record.get("case_id")

        require(
            nonempty(case_id),
            "Invalid prediction case ID"
        )

        require(
            case_id not in index,
            "Duplicate prediction"
        )

        state = record.get("state")

        require(
            state in STATES,
            "Invalid predicted state"
        )

        require(
            record.get("decision")
            == EXPECTED_DECISION[state],
            "Decision/state contradiction"
        )

        require(
            nonempty(
                record.get("confirmation_method")
            ),
            "Prediction method required"
        )

        require(
            valid_sha256(
                record.get("evidence_sha256")
            ),
            "Invalid prediction evidence fingerprint"
        )

        if record["decision"] == "POSITIVE":

            require(
                nonempty(record.get("class_id")),
                "Positive classification required"
            )

            require(
                valid_cwe(record.get("cwe")),
                "Positive CWE required"
            )

        else:

            require(
                record.get("class_id") is None
                and record.get("cwe") is None,
                "Unexpected positive classification"
            )

        index[case_id] = record

    expected_ids = {
        case["case_id"]
        for case in dataset["cases"]
    }

    require(
        set(index) == expected_ids,
        "Missing or unexpected predictions"
    )

    return index


# ==========================================
# METRIC CALCULATION
# ==========================================

def calculate(rows):

    counts = Counter()

    for row in rows:

        counts["total"] += 1

        state_correct = row["state_correct"]
        method_correct = row["method_correct"]

        counts["state_correct"] += state_correct
        counts["method_correct"] += method_correct

        counts["unsupported_confirmation"] += (
            row["unsupported_confirmation"]
        )

        if row["manual"]:

            counts["manual"] += 1

            counts["manual_correct"] += (
                row["decision"] == "ABSTAIN"
                and state_correct
                and method_correct
            )

            continue

        counts["automated"] += 1

        label = row["label"]
        decision = row["decision"]

        if label:
            counts["positive_cases"] += 1
        else:
            counts["negative_cases"] += 1

        if decision == "ABSTAIN":

            if label:
                counts["abstained_positive"] += 1
            else:
                counts["abstained_negative"] += 1

            continue

        counts["covered"] += 1

        if decision == "POSITIVE":

            counts["positive_claims"] += 1

            if label:

                counts["tp"] += 1

                if row["strict_match"]:
                    counts["strict_tp"] += 1
                else:
                    counts["classification_mismatch"] += 1

            else:
                counts["fp"] += 1

        elif decision == "NEGATIVE":

            if label:
                counts["fn"] += 1
            else:
                counts["tn"] += 1

    tp = counts["tp"]
    fp = counts["fp"]
    tn = counts["tn"]
    fn = counts["fn"]
    strict_tp = counts["strict_tp"]

    positives = counts["positive_cases"]
    negatives = counts["negative_cases"]

    auto = counts["automated"]
    covered = counts["covered"]

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, positives)

    strict_precision = ratio(
        strict_tp,
        counts["positive_claims"]
    )

    strict_recall = ratio(
        strict_tp,
        positives
    )

    fpr = ratio(fp, fp + tn)

    strict_f1 = harmonic(
        strict_precision,
        strict_recall
    )

    # No detected positives despite positive
    # ground truth: explicit zero F1.
    if positives and strict_tp == 0:

        strict_f1 = 0.0

    lenient_f1 = harmonic(
        precision,
        recall
    )

    if positives and tp == 0:
        lenient_f1 = 0.0

    youden = (
        strict_recall - fpr
        if strict_recall is not None
        and fpr is not None
        else None
    )

    pair_groups = defaultdict(list)

    for row in rows:

        if row["pair_id"] is not None:

            pair_groups[
                row["pair_id"]
            ].append(row)

    pair_passed = 0
    decoys = 0
    decoy_false_positives = 0
    decoy_abstentions = 0

    for members in pair_groups.values():

        correct = []

        for row in members:

            if not row["label"]:

                decoys += 1

                decoy_false_positives += (
                    row["decision"] == "POSITIVE"
                )

                decoy_abstentions += (
                    row["decision"] == "ABSTAIN"
                )

            expected = (
                "POSITIVE"
                if row["label"]
                else "NEGATIVE"
            )

            correct.append(
                row["decision"] == expected
                and (
                    not row["label"]
                    or row["strict_match"]
                )
                and row["state_correct"]
                and row["method_correct"]
            )

        if len(correct) == 2 and all(correct):
            pair_passed += 1

    return {
        "total_cases": counts["total"],
        "automated_cases": auto,
        "manual_cases": counts["manual"],
        "manual_correct": counts["manual_correct"],

        "positive_cases": positives,
        "negative_cases": negatives,

        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,

        "abstained_positive":
            counts["abstained_positive"],

        "abstained_negative":
            counts["abstained_negative"],

        "precision": precision,
        "recall": recall,
        "f1": lenient_f1,

        "strict_tp": strict_tp,
        "strict_precision": strict_precision,
        "strict_recall": strict_recall,
        "strict_f1": strict_f1,

        "classification_mismatch":
            counts["classification_mismatch"],

        "coverage": ratio(covered, auto),

        "abstention_rate":
            ratio(auto - covered, auto),

        "accuracy":
            ratio(tp + tn, auto),

        "covered_accuracy":
            ratio(tp + tn, covered),

        "fpr": fpr,

        "fpr_all_negative":
            ratio(fp, negatives),

        "youden_j": youden,

        "majority_baseline_accuracy":
            ratio(max(positives, negatives), auto),

        "manual_routing_accuracy":
            ratio(
                counts["manual_correct"],
                counts["manual"]
            ),

        "state_agreement":
            ratio(
                counts["state_correct"],
                counts["total"]
            ),

        "method_agreement":
            ratio(
                counts["method_correct"],
                counts["total"]
            ),

        "unsupported_confirmations":
            counts["unsupported_confirmation"],

        "pair_count": len(pair_groups),

        "pair_passed": pair_passed,

        "pair_accuracy":
            ratio(pair_passed, len(pair_groups)),

        "decoy_count": decoys,

        "decoy_false_positives":
            decoy_false_positives,

        "decoy_abstentions":
            decoy_abstentions,

        "decoy_fpr":
            ratio(
                decoy_false_positives,
                decoys - decoy_abstentions
            )
    }


# ==========================================
# ACCEPTANCE GATES
# ==========================================

def acceptance(metrics):

    t = THRESHOLDS
    failures = []

    def check(condition, name):

        if not condition:
            failures.append(name)

    check(
        metrics["unsupported_confirmations"] == 0,
        "Unsupported confirmation claims"
    )

    if metrics["manual_cases"]:

        check(
            metrics["manual_routing_accuracy"] == 1,
            "Incorrect manual routing"
        )

    if metrics["automated_cases"] == 0:

        return {
            "status": (
                "FAIL"
                if failures
                else "MANUAL_ONLY"
            ),
            "failures": failures
        }

    check(
        metrics["positive_cases"]
        >= t["min_positive"],
        "Insufficient positive cases"
    )

    check(
        metrics["negative_cases"]
        >= t["min_negative"],
        "Insufficient negative cases"
    )

    check(
        metrics["pair_count"]
        >= t["min_pairs"],
        "Insufficient near-miss pairs"
    )

    for field, threshold in (
        ("strict_precision", t["precision"]),
        ("strict_recall", t["recall"]),
        ("strict_f1", t["f1"]),
        ("coverage", t["coverage"]),
        ("youden_j", t["youden"]),
        ("state_agreement", t["state_agreement"]),
        ("method_agreement", t["method_agreement"]),
        ("pair_accuracy", t["pair_accuracy"])
    ):

        check(
            at_least(metrics[field], threshold),
            field
        )

    check(
        at_most(metrics["fpr"], t["fpr_max"]),
        "False-positive rate"
    )

    check(
        at_most(
            metrics["decoy_fpr"],
            t["decoy_fpr_max"]
        ),
        "Near-miss false-positive rate"
    )

    return {
        "status": (
            "FAIL"
            if failures
            else "METRIC_GATE_PASS"
        ),
        "failures": failures
    }


# ==========================================
# MAIN BENCHMARK EVALUATOR
# ==========================================

def evaluate(dataset, predictions):

    manifest = validate_dataset(dataset)

    index = validate_predictions(
        dataset,
        predictions
    )

    rows = []
    groups = defaultdict(list)

    for case in dataset["cases"]:

        prediction = index[case["case_id"]]

        class_id = case["class_id"]

        expected_cwe = (
            dataset["classes"][class_id]["cwe"]
        )

        strict_match = (
            prediction.get("class_id") == class_id
            and prediction.get("cwe") == expected_cwe
        )

        state_correct = (
            prediction["state"]
            == case["expected_state"]
        )

        method_correct = (
            prediction["confirmation_method"]
            == case["confirmation_method"]
        )

        unsupported = (
            prediction["state"] == "CONFIRMED"
            and (
                not state_correct
                or not method_correct
                or not strict_match
                or case["condition_present"] is not True
            )
        )

        row = {
            "case_id": case["case_id"],
            "class_id": class_id,
            "pair_id": case.get("pair_id"),

            "manual": (
                case["applicability"] == "MANUAL"
            ),

            "label": case["condition_present"],

            "decision": prediction["decision"],

            "strict_match": strict_match,
            "state_correct": state_correct,
            "method_correct": method_correct,

            "unsupported_confirmation":
                unsupported
        }

        rows.append(row)
        groups[class_id].append(row)

    per_class = {}

    for class_id, members in groups.items():

        metrics = calculate(members)

        per_class[class_id] = {
            "metrics": metrics,
            "acceptance": acceptance(metrics)
        }

    pooled = calculate(rows)

    automated_classes = [
        result["metrics"]
        for result in per_class.values()
        if result["metrics"]["automated_cases"] > 0
    ]

    macro_f1 = mean([
        metrics["strict_f1"]
        for metrics in automated_classes
    ])

    all_classes_pass = all(
        result["acceptance"]["status"]
        in (
            "METRIC_GATE_PASS",
            "MANUAL_ONLY"
        )
        for result in per_class.values()
    )

    metric_gate = (
        bool(automated_classes)
        and all_classes_pass
        and at_least(
            macro_f1,
            THRESHOLDS["f1"]
        )
    )

    return {
        "benchmark_version": VERSION,
        "dataset_id": dataset["dataset_id"],
        "dataset_version": dataset["dataset_version"],
        "dataset_split": dataset["split"],
        "module_id": dataset["module_id"],
        "module_version": predictions["module_version"],

        "manifest": manifest,

        "prediction_sha256":
            fingerprint(predictions),

        "per_class": per_class,
        "pooled": pooled,
        "macro_strict_f1": macro_f1,

        "thresholds": dict(THRESHOLDS),

        "metric_gate_pass": metric_gate,

        # Metrics alone do not establish
        # independent evidence validity.
        "evidence_content_verified": False,
        "independence_verified": False,
        "portfolio_approved": False,

        "limitations": [
            "Evidence fingerprints validated structurally",
            "Ground-truth claims not independently verified",
            "Dataset independence not yet verified",
            "No statistical confidence intervals",
            "Majority baseline is descriptive of this dataset"
        ]
    }


def unique_keys(items):

    result = {}

    for key, value in items:

        require(
            key not in result,
            "Duplicate JSON key: " + key
        )

        result[key] = value

    return result


def load_json(path):

    return json.loads(
        Path(path).read_text(),
        object_pairs_hook=unique_keys
    )


def main():

    parser = argparse.ArgumentParser(
        description="Offline Workbench benchmark"
    )

    parser.add_argument("dataset")
    parser.add_argument("predictions")

    parser.add_argument(
        "--output",
        required=True
    )

    args = parser.parse_args()

    report = evaluate(
        load_json(args.dataset),
        load_json(args.predictions)
    )

    with Path(args.output).open("x") as file:

        json.dump(
            report,
            file,
            indent=2,
            allow_nan=False
        )

    print("Benchmark complete.")
    print("Macro strict F1:", report["macro_strict_f1"])
    print("Metric gate:", report["metric_gate_pass"])
    print("Portfolio approved: False")


if __name__ == "__main__":
    main()

