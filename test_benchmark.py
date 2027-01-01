import unittest

from core.benchmark import (
    BenchmarkError,
    evaluate,
    fingerprint,
    validate_dataset
)


def fixture(
    positive=20,
    negative=20,
    classes=("headers",)
):

    dataset = {
        "schema_version": "1.0",
        "dataset_id": "VALIDATOR-FIXTURE",
        "dataset_version": "1",
        "module_id": "validator-test",
        "split": "VALIDATOR_FIXTURE",

        "classes": {
            class_id: {
                "cwe": "CWE-693",
                "condition": (
                    "Synthetic validator condition"
                )
            }
            for class_id in classes
        },

        "cases": []
    }

    records = []

    for class_id in classes:

        for label, count in (
            (True, positive),
            (False, negative)
        ):

            state = (
                "OBSERVED"
                if label
                else "NO_FINDING"
            )

            for number in range(count):

                case_id = (
                    f"{class_id}-{label}-{number}"
                )

                pair_id = (
                    f"{class_id}-pair-{number}"
                    if number < min(positive, negative)
                    else None
                )

                dataset["cases"].append({

                    "case_id": case_id,
                    "class_id": class_id,
                    "pair_id": pair_id,

                    "target_group":
                        f"{class_id}-{number}",

                    "condition_present": label,
                    "expected_state": state,

                    "confirmation_method":
                        "fixture-review",

                    "ground_truth_source":
                        "Synthetic validator fixture",

                    "ground_truth_sha256":
                        fingerprint(case_id),

                    "applicability": "AUTOMATED"
                })

                records.append({

                    "case_id": case_id,
                    "state": state,

                    "decision": (
                        "POSITIVE"
                        if label
                        else "NEGATIVE"
                    ),

                    "class_id": (
                        class_id
                        if label
                        else None
                    ),

                    "cwe": (
                        "CWE-693"
                        if label
                        else None
                    ),

                    "confirmation_method":
                        "fixture-review",

                    "evidence_sha256":
                        fingerprint(case_id)
                })

    predictions = {
        "schema_version": "1.0",
        "dataset_sha256": fingerprint(dataset),
        "module_id": "validator-test",
        "module_version": "1",
        "predictions": records
    }

    return dataset, predictions


def abstain(record):

    record.update({
        "state": "NEEDS_MANUAL",
        "decision": "ABSTAIN",
        "class_id": None,
        "cwe": None
    })


class BenchmarkTests(unittest.TestCase):

    def test_perfect_detector(self):

        d, p = fixture()

        result = evaluate(d, p)

        self.assertEqual(
            result["macro_strict_f1"], 1
        )

        self.assertTrue(
            result["metric_gate_pass"]
        )

        self.assertFalse(
            result["portfolio_approved"]
        )

    def test_confusion_matrix(self):

        d, p = fixture()

        p["predictions"][0].update({
            "state": "NO_FINDING",
            "decision": "NEGATIVE",
            "class_id": None,
            "cwe": None
        })

        p["predictions"][20].update({
            "state": "OBSERVED",
            "decision": "POSITIVE",
            "class_id": "headers",
            "cwe": "CWE-693"
        })

        m = evaluate(d, p)["pooled"]

        self.assertEqual(
            (m["tp"], m["fp"], m["tn"], m["fn"]),
            (19, 1, 19, 1)
        )

        self.assertAlmostEqual(m["recall"], .95)
        self.assertAlmostEqual(m["fpr"], .05)
        self.assertAlmostEqual(m["youden_j"], .90)

    def test_flag_everything(self):

        d, p = fixture()

        for record in p["predictions"]:

            record.update({
                "state": "OBSERVED",
                "decision": "POSITIVE",
                "class_id": "headers",
                "cwe": "CWE-693"
            })

        r = evaluate(d, p)

        self.assertEqual(r["pooled"]["recall"], 1)
        self.assertEqual(r["pooled"]["fpr"], 1)
        self.assertEqual(r["pooled"]["youden_j"], 0)

        self.assertFalse(r["metric_gate_pass"])

    def test_abstention_penalizes_recall(self):

        d, p = fixture()

        for record in p["predictions"][:10]:
            abstain(record)

        r = evaluate(d, p)

        self.assertEqual(
            r["pooled"]["strict_precision"], 1
        )

        self.assertEqual(
            r["pooled"]["strict_recall"], .50
        )

        self.assertEqual(
            r["pooled"]["coverage"], .75
        )

        self.assertFalse(r["metric_gate_pass"])

    def test_abstain_everything(self):

        d, p = fixture()

        for record in p["predictions"]:
            abstain(record)

        r = evaluate(d, p)

        self.assertEqual(r["pooled"]["coverage"], 0)
        self.assertEqual(r["pooled"]["strict_f1"], 0)

        self.assertIsNone(
            r["pooled"]["strict_precision"]
        )

        self.assertFalse(r["metric_gate_pass"])

    def test_wrong_cwe(self):

        d, p = fixture()

        p["predictions"][0]["cwe"] = "CWE-79"

        m = evaluate(d, p)["pooled"]

        self.assertEqual(m["recall"], 1)
        self.assertEqual(m["strict_recall"], .95)

    def test_unsupported_confirmation(self):

        d, p = fixture()

        p["predictions"][0]["state"] = "CONFIRMED"

        r = evaluate(d, p)

        self.assertEqual(
            r["pooled"]["unsupported_confirmations"],
            1
        )

        self.assertFalse(r["metric_gate_pass"])

    def test_method_mismatch(self):

        d, p = fixture()

        p["predictions"][0][
            "confirmation_method"
        ] = "incorrect-method"

        m = evaluate(d, p)["pooled"]

        self.assertEqual(
            m["method_agreement"],
            39 / 40
        )

    def test_pair_failure(self):

        d, p = fixture()

        abstain(p["predictions"][0])

        m = evaluate(d, p)["pooled"]

        self.assertEqual(m["pair_count"], 20)
        self.assertEqual(m["pair_passed"], 19)

    def test_near_miss_false_positive(self):

        d, p = fixture()

        p["predictions"][20].update({
            "state": "OBSERVED",
            "decision": "POSITIVE",
            "class_id": "headers",
            "cwe": "CWE-693"
        })

        m = evaluate(d, p)["pooled"]

        self.assertEqual(m["decoy_fpr"], .05)

    def test_decoy_abstention(self):

        d, p = fixture()

        abstain(p["predictions"][20])

        m = evaluate(d, p)["pooled"]

        self.assertEqual(m["decoy_abstentions"], 1)
        self.assertEqual(m["pair_accuracy"], .95)

    def test_majority_baseline(self):

        d, p = fixture(
            positive=20,
            negative=80
        )

        r = evaluate(d, p)

        self.assertEqual(
            r["pooled"]["majority_baseline_accuracy"],
            .80
        )

    def test_macro_detects_class_collapse(self):

        d, p = fixture(
            classes=("headers", "cookies")
        )

        for record in p["predictions"]:

            if record["case_id"].startswith(
                "cookies-True"
            ):

                record.update({
                    "state": "NO_FINDING",
                    "decision": "NEGATIVE",
                    "class_id": None,
                    "cwe": None
                })

        r = evaluate(d, p)

        self.assertEqual(
            r["per_class"]["cookies"]
            ["metrics"]["strict_f1"],
            0
        )

        self.assertEqual(
            r["macro_strict_f1"],
            .50
        )

        self.assertFalse(r["metric_gate_pass"])

    def test_manual_routing(self):

        d, p = fixture()

        d["classes"]["logic"] = {
            "cwe": "CWE-840",
            "condition": "Manual workflow review"
        }

        d["cases"].append({
            "case_id": "manual-1",
            "class_id": "logic",
            "target_group": "manual-target",
            "condition_present": None,
            "expected_state": "NEEDS_MANUAL",
            "confirmation_method": "analyst-review",
            "ground_truth_source": "Synthetic fixture",
            "ground_truth_sha256": fingerprint("manual"),
            "applicability": "MANUAL"
        })

        p["predictions"].append({
            "case_id": "manual-1",
            "state": "NEEDS_MANUAL",
            "decision": "ABSTAIN",
            "confirmation_method": "analyst-review",
            "evidence_sha256": fingerprint("manual")
        })

        p["dataset_sha256"] = fingerprint(d)

        r = evaluate(d, p)

        self.assertEqual(
            r["per_class"]["logic"]
            ["acceptance"]["status"],
            "MANUAL_ONLY"
        )

        self.assertEqual(
            r["pooled"]["coverage"],
            1
        )

    def test_insufficient_sample(self):

        d, p = fixture(1, 1)

        r = evaluate(d, p)

        self.assertFalse(r["metric_gate_pass"])

    def test_missing_prediction(self):

        d, p = fixture()

        p["predictions"].pop()

        with self.assertRaises(BenchmarkError):
            evaluate(d, p)

    def test_duplicate_prediction(self):

        d, p = fixture()

        p["predictions"].append(
            p["predictions"][0].copy()
        )

        with self.assertRaises(BenchmarkError):
            evaluate(d, p)

    def test_duplicate_ground_truth(self):

        d, p = fixture()

        d["cases"].append(
            d["cases"][0].copy()
        )

        with self.assertRaises(BenchmarkError):
            validate_dataset(d)

    def test_dataset_fingerprint_mismatch(self):

        d, p = fixture()

        d["dataset_version"] = "changed"

        with self.assertRaises(BenchmarkError):
            evaluate(d, p)

    def test_invalid_ground_truth_state(self):

        d, p = fixture()

        d["cases"][0]["expected_state"] = (
            "NO_FINDING"
        )

        with self.assertRaises(BenchmarkError):
            validate_dataset(d)

    def test_invalid_evidence_hash(self):

        d, p = fixture()

        p["predictions"][0][
            "evidence_sha256"
        ] = "invalid"

        with self.assertRaises(BenchmarkError):
            evaluate(d, p)

    def test_broken_decoy_pair(self):

        d, p = fixture()

        d["cases"][0]["pair_id"] = "unmatched"

        with self.assertRaises(BenchmarkError):
            validate_dataset(d)

    def test_missing_class(self):

        d, p = fixture()

        d["classes"]["missing"] = {
            "cwe": "CWE-79",
            "condition": "Missing class fixtures"
        }

        with self.assertRaises(BenchmarkError):
            validate_dataset(d)

    def test_manual_automation_contradiction(self):

        d, p = fixture()

        d["cases"][0]["applicability"] = "MANUAL"

        with self.assertRaises(BenchmarkError):
            validate_dataset(d)


if __name__ == "__main__":
    unittest.main()

