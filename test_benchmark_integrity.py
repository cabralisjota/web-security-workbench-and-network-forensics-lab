import copy
import json
import tempfile
import unittest

from pathlib import Path

from benchmarks.accuracy import fingerprint

from benchmarks.integrity import (
    IntegrityError,
    artifact_path,
    freeze_dataset,
    sha256_file,
    verify_frozen
)


class IntegrityTests(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.root = Path(self.temp.name)

        self.dataset = {
            "schema_version": "1.0",
            "dataset_id": "integrity-fixture",
            "dataset_version": "1",
            "developers": ["developer-a"],
            "cases": []
        }

        for split in (
            "development",
            "holdout"
        ):

            for vulnerable in (
                True,
                False
            ):

                self.add_case(
                    split,
                    vulnerable
                )

    def tearDown(self):

        self.temp.cleanup()

    def add_case(self, split, vulnerable):

        cid = f"{split}-{int(vulnerable)}"

        input_file = self.root / (
            cid + ".input"
        )

        input_file.write_text(
            "Synthetic input: " + cid
        )

        case = {
            "case_id": cid,
            "module": "headers",
            "vulnerability_class": "missing_header",
            "condition_id": "header_presence",
            "vulnerable": vulnerable,
            "automatable": True,

            "expected_state": (
                "OBSERVED"
                if vulnerable
                else "NO_FINDING"
            ),

            "confirmation_method":
                "header inspection",

            "ground_truth_source":
                "Synthetic integrity fixture",

            "case_type": (
                "vulnerable"
                if vulnerable
                else "near_miss"
            ),

            "pair_id": split + "-pair",
            "split": split,
            "target_group": split + "-group",

            "input_artifact": input_file.name,
            "input_sha256": sha256_file(input_file)
        }

        truth_file = self.root / (
            cid + ".review.json"
        )

        review = dict(case)

        review.update({
            "reviewer": "reviewer-b",
            "review_status": "APPROVED"
        })

        truth_file.write_text(
            json.dumps(review)
        )

        case["truth_artifact"] = (
            truth_file.name
        )

        case["truth_sha256"] = (
            sha256_file(truth_file)
        )

        self.dataset["cases"].append(case)

    def freeze(self):

        return freeze_dataset(
            self.dataset,
            self.root
        )

    def test_valid_dataset(self):

        manifest = self.freeze()

        self.assertTrue(
            manifest["artifact_integrity_verified"]
        )

        self.assertEqual(
            manifest["case_count"],
            4
        )

    def test_frozen_verification(self):

        manifest = self.freeze()

        checkpoint = fingerprint(manifest)

        result = verify_frozen(
            self.dataset,
            self.root,
            manifest,
            checkpoint
        )

        self.assertEqual(result, manifest)

    def test_input_tampering(self):

        case = self.dataset["cases"][0]

        path = self.root / case["input_artifact"]

        path.write_text("Modified evidence")

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_truth_tampering(self):

        case = self.dataset["cases"][0]

        path = self.root / case["truth_artifact"]

        path.write_text("Modified truth")

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_missing_artifact(self):

        case = self.dataset["cases"][0]

        path = self.root / case["input_artifact"]

        path.unlink()

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_absolute_path_rejected(self):

        with self.assertRaises(IntegrityError):

            artifact_path(
                self.root,
                "/etc/passwd"
            )

    def test_path_traversal_rejected(self):

        with self.assertRaises(IntegrityError):

            artifact_path(
                self.root,
                "../outside"
            )

    def test_group_leakage(self):

        cases = self.dataset["cases"]

        cases[2]["target_group"] = (
            cases[0]["target_group"]
        )

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_input_hash_leakage(self):

        cases = self.dataset["cases"]

        cases[2]["input_artifact"] = (
            cases[0]["input_artifact"]
        )

        cases[2]["input_sha256"] = (
            cases[0]["input_sha256"]
        )

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_duplicate_observation(self):

        cases = self.dataset["cases"]

        duplicate = copy.deepcopy(cases[0])

        duplicate["case_id"] = "duplicate"
        duplicate["case_type"] = "vulnerable"
        duplicate["pair_id"] = None

        cases.append(duplicate)

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_review_label_mismatch(self):

        case = self.dataset["cases"][0]

        path = self.root / case["truth_artifact"]

        review = json.loads(path.read_text())

        review["vulnerable"] = False

        path.write_text(json.dumps(review))

        case["truth_sha256"] = sha256_file(path)

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_developer_review_rejected(self):

        case = self.dataset["cases"][0]

        path = self.root / case["truth_artifact"]

        review = json.loads(path.read_text())

        review["reviewer"] = "DEVELOPER-A"

        path.write_text(json.dumps(review))

        case["truth_sha256"] = sha256_file(path)

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_unapproved_review(self):

        case = self.dataset["cases"][0]

        path = self.root / case["truth_artifact"]

        review = json.loads(path.read_text())

        review["review_status"] = "PENDING"

        path.write_text(json.dumps(review))

        case["truth_sha256"] = sha256_file(path)

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_dataset_modified_after_freeze(self):

        manifest = self.freeze()

        checkpoint = fingerprint(manifest)

        self.dataset["dataset_version"] = "2"

        with self.assertRaises(IntegrityError):

            verify_frozen(
                self.dataset,
                self.root,
                manifest,
                checkpoint
            )

    def test_manifest_modified(self):

        manifest = self.freeze()

        checkpoint = fingerprint(manifest)

        manifest["case_count"] = 999

        with self.assertRaises(IntegrityError):

            verify_frozen(
                self.dataset,
                self.root,
                manifest,
                checkpoint
            )

    def test_missing_holdout(self):

        self.dataset["cases"] = [
            case
            for case in self.dataset["cases"]
            if case["split"] == "development"
        ]

        with self.assertRaises(IntegrityError):

            self.freeze()

    def test_no_false_independence_claim(self):

        manifest = self.freeze()

        self.assertFalse(
            manifest["independence_verified"]
        )

        self.assertFalse(
            manifest["portfolio_approved"]
        )


if __name__ == "__main__":
    unittest.main()

