import copy
import unittest

from benchmarks.accuracy import (
    evaluate,
    validate_dataset,
    fingerprint
)


def fixture():

    cases = []
    predictions = {}

    for i in range(20):

        for vulnerable in (True, False):

            cid = f"{i}-{int(vulnerable)}"

            state = (
                "OBSERVED"
                if vulnerable
                else "NO_FINDING"
            )

            case = {
                "case_id": cid,
                "module": "headers",
                "vulnerability_class": "missing_header",
                "condition_id": "header_presence",
                "vulnerable": vulnerable,
                "automatable": True,
                "expected_state": state,
                "confirmation_method": "header inspection",
                "ground_truth_source": "synthetic fixture",
                "case_type": (
                    "vulnerable"
                    if vulnerable
                    else "near_miss"
                ),
                "pair_id": f"pair-{i}",
                "split": "development"
            }

            cases.append(case)

            predictions[cid] = {
                "state": state,
                "vulnerability_class": "missing_header",
                "condition_id": "header_presence",
                "confirmation_method": "header inspection"
            }

    return {
        "schema_version": "1.0",
        "cases": cases
    }, predictions


class AccuracyTests(unittest.TestCase):

    def setUp(self):
        self.data, self.pred = fixture()

    def result(self):
        return evaluate(self.data, self.pred)

    def test_perfect_detector(self):

        r = self.result()

        self.assertEqual(r["macro_f1"], 1.0)
        self.assertEqual(r["pooled"]["tp"], 20)
        self.assertEqual(r["pooled"]["tn"], 20)
        self.assertTrue(
            r["numerical_thresholds_passed"]
        )

    def test_flag_everything(self):

        for p in self.pred.values():
            p["state"] = "OBSERVED"

        r = self.result()["pooled"]

        self.assertEqual(r["recall"], 1.0)
        self.assertEqual(r["fpr"], 1.0)
        self.assertEqual(r["youden"], 0.0)

    def test_flag_nothing(self):

        for p in self.pred.values():
            p["state"] = "NO_FINDING"

        r = self.result()

        self.assertEqual(r["pooled"]["recall"], 0.0)
        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_abstain_everything(self):

        for p in self.pred.values():
            p["state"] = "NEEDS_MANUAL"

        r = self.result()

        self.assertEqual(r["pooled"]["coverage"], 0.0)
        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_known_confusion_matrix(self):

        self.pred["0-1"]["state"] = "NO_FINDING"
        self.pred["1-0"]["state"] = "OBSERVED"

        r = self.result()["pooled"]

        self.assertEqual(r["tp"], 19)
        self.assertEqual(r["tn"], 19)
        self.assertEqual(r["fp"], 1)
        self.assertEqual(r["fn"], 1)

        self.assertAlmostEqual(r["precision"], .95)
        self.assertAlmostEqual(r["recall"], .95)
        self.assertAlmostEqual(r["f1"], .95)
        self.assertAlmostEqual(r["fpr"], .05)
        self.assertAlmostEqual(r["youden"], .90)

    def test_pair_failure(self):

        self.pred["0-1"]["state"] = "NO_FINDING"
        self.pred["1-0"]["state"] = "OBSERVED"

        self.assertAlmostEqual(
            self.result()["pooled"]["paired_accuracy"],
            .90
        )

    def test_wrong_class(self):

        self.pred["0-1"]["vulnerability_class"] = "wrong"

        r = self.result()["pooled"]

        self.assertEqual(r["wrong_class"], 1)
        self.assertEqual(r["tp"], 19)
        self.assertEqual(r["lenient"]["tp"], 20)

    def test_wrong_condition(self):

        self.pred["0-1"]["condition_id"] = "wrong"

        r = self.result()["pooled"]

        self.assertEqual(r["tp"], 19)
        self.assertEqual(r["lenient"]["tp"], 19)

    def test_unsupported_confirmation(self):

        self.pred["0-1"]["state"] = "CONFIRMED"

        r = self.result()

        self.assertEqual(
            r["pooled"]["unsupported_confirmations"],
            1
        )

        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_wrong_confirmation_method(self):

        self.pred["0-1"]["confirmation_method"] = "wrong"

        self.assertAlmostEqual(
            self.result()["pooled"]["state_accuracy"],
            39 / 40
        )

    def test_majority_baseline(self):

        self.assertEqual(
            self.result()["pooled"][
                "majority_baseline_accuracy"
            ],
            .5
        )

    def test_duplicate_case(self):

        self.data["cases"].append(
            copy.deepcopy(self.data["cases"][0])
        )

        with self.assertRaises(ValueError):
            validate_dataset(self.data)

    def test_incomplete_pair(self):

        self.data["cases"].pop()

        with self.assertRaises(ValueError):
            validate_dataset(self.data)

    def test_missing_prediction(self):

        self.pred.pop("0-1")

        with self.assertRaises(ValueError):
            self.result()

    def test_unexpected_prediction(self):

        self.pred["unknown"] = {"state": "NO_FINDING"}

        with self.assertRaises(ValueError):
            self.result()

    def test_fingerprint_changes(self):

        before = fingerprint(self.data)

        self.data["cases"][0]["ground_truth_source"] = (
            "changed"
        )

        self.assertNotEqual(
            before, fingerprint(self.data)
        )

    def test_pair_split_leakage(self):

        self.data["cases"][0]["split"] = "holdout"

        with self.assertRaises(ValueError):
            validate_dataset(self.data)

    def test_manual_case(self):

        case = copy.deepcopy(self.data["cases"][0])

        case.update({
            "case_id": "manual-1",
            "automatable": False,
            "expected_state": "NEEDS_MANUAL",
            "case_type": "manual",
            "pair_id": None
        })

        self.data["cases"].append(case)

        self.pred["manual-1"] = {
            "state": "NEEDS_MANUAL",
            "confirmation_method": "header inspection"
        }

        r = self.result()["pooled"]

        self.assertEqual(r["manual_accuracy"], 1.0)
        self.assertEqual(r["coverage"], 1.0)

    def test_minority_class_collapse(self):

        for case in self.data["cases"][:2]:

            case["vulnerability_class"] = "rare_class"

            self.pred[case["case_id"]]["state"] = (
                "NO_FINDING"
            )

        r = self.result()

        self.assertGreater(
            r["pooled"]["accuracy"], .95
        )

        self.assertAlmostEqual(
            r["macro_f1"], .50
        )

        self.assertEqual(
            r["per_class"][
                "development / headers / rare_class"
            ]["f1"],
            0.0
        )

        self.assertEqual(
            r["per_class"][
                "development / headers / missing_header"
            ]["f1"],
            1.0
        )

        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_insufficient_sample(self):

        self.data["cases"] = self.data["cases"][:2]

        self.pred = {
            k: self.pred[k]
            for k in ("0-1", "0-0")
        }

        r = self.result()

        self.assertEqual(r["pooled"]["accuracy"], 1)

        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_confusion_conservation(self):

        self.pred["0-1"]["vulnerability_class"] = (
            "incorrect"
        )

        m = self.result()["pooled"]

        self.assertEqual(
            sum(
                m[key]
                for key in (
                    "tp",
                    "tn",
                    "fp",
                    "fn",
                    "abstain_positive",
                    "abstain_negative"
                )
            ),
            m["cases"]
        )

    def test_wrong_class_penalizes_precision(self):

        self.pred["0-1"]["vulnerability_class"] = (
            "incorrect"
        )

        m = self.result()["pooled"]

        self.assertEqual(m["precision"], .95)
        self.assertEqual(m["recall"], .95)
        self.assertEqual(m["fp"], 0)

        self.assertEqual(
            m["incorrect_positive_claims"],
            1
        )

    def test_negative_method_mismatch(self):

        self.pred["0-0"]["confirmation_method"] = (
            "incorrect"
        )

        m = self.result()["pooled"]

        self.assertEqual(
            m["method_accuracy"],
            39 / 40
        )

        self.assertEqual(
            m["state_accuracy"],
            39 / 40
        )

    def test_fpr_with_abstention(self):

        self.pred["0-0"]["state"] = "OBSERVED"
        self.pred["1-0"]["state"] = "NEEDS_MANUAL"

        m = self.result()["pooled"]

        self.assertAlmostEqual(m["fpr"], 1 / 20)

        self.assertAlmostEqual(
            m["fpr_covered"],
            1 / 19
        )

        self.assertFalse(
            self.result()["numerical_thresholds_passed"]
        )

    def test_manual_only_class(self):

        case = copy.deepcopy(
            self.data["cases"][0]
        )

        case.update({
            "case_id": "manual-2",
            "vulnerability_class": "business_logic",
            "automatable": False,
            "expected_state": "NEEDS_MANUAL",
            "case_type": "manual",
            "pair_id": None
        })

        self.data["cases"].append(case)

        self.pred["manual-2"] = {
            "state": "NEEDS_MANUAL",
            "confirmation_method": "header inspection"
        }

        r = self.result()

        self.assertEqual(r["macro_f1"], 1)

        self.assertTrue(
            r["numerical_thresholds_passed"]
        )

        self.assertTrue(
            r["per_class"][
                "development / headers / business_logic"
            ]["acceptance"]["manual_only"]
        )

    def test_manual_only_not_auto_certified(self):

        case = copy.deepcopy(
            self.data["cases"][0]
        )

        case.update({
            "automatable": False,
            "expected_state": "NEEDS_MANUAL",
            "case_type": "manual",
            "pair_id": None
        })

        self.data["cases"] = [case]

        self.pred = {
            case["case_id"]: {
                "state": "NEEDS_MANUAL",
                "confirmation_method": "header inspection"
            }
        }

        r = self.result()

        self.assertIsNone(r["macro_f1"])

        self.assertFalse(
            r["numerical_thresholds_passed"]
        )

    def test_no_automatic_certification(self):

        self.assertFalse(
            self.result()["portfolio_certified"]
        )


if __name__ == "__main__":
    unittest.main()
