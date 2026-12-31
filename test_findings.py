import unittest
import hashlib
import json

from dataclasses import replace

from core.findings import (
    Finding,
    FindingState,
    EvidenceRef
)


def evidence(role, content):

    return EvidenceRef(
        evidence_id=role,
        sha256=hashlib.sha256(content.encode()).hexdigest(),
        role=role
    )


OBS = evidence("observation", "synthetic response")
TEST = evidence("test", "synthetic vulnerable behavior")
CTRL = evidence("control", "synthetic corrected behavior")
REVIEW = evidence("review", "synthetic review decision")


class FindingTests(unittest.TestCase):

    def base(self):

        return Finding(
            title="Test security finding",
            source_module="validation_lab",
            finding_class="bola",
            claim_type="vulnerability",
            state=FindingState.OBSERVED,
            evidence=(OBS,)
        )

    def confirmed(self):

        return replace(
            self.base(),
            state=FindingState.CONFIRMED,
            evidence=(TEST, CTRL),
            method="Authorized two-account comparison",
            rationale="Synthetic ownership violation"
        )

    def test_observed(self):
        self.assertTrue(self.base().validate())

    def test_missing_evidence(self):

        with self.assertRaises(ValueError):
            replace(self.base(), evidence=()).validate()

    def test_invalid_hash(self):

        bad = EvidenceRef(
            "bad", "invalid", "observation"
        )

        with self.assertRaises(ValueError):
            replace(
                self.base(), evidence=(bad,)
            ).validate()

    def test_indicator_requires_method(self):

        with self.assertRaises(ValueError):
            replace(
                self.base(),
                state=FindingState.INDICATOR
            ).validate()

    def test_valid_indicator(self):

        self.assertTrue(
            replace(
                self.base(),
                state=FindingState.INDICATOR,
                method="Controlled comparison"
            ).validate()
        )

    def test_valid_confirmed(self):
        self.assertTrue(self.confirmed().validate())

    def test_missing_control_rejected(self):

        with self.assertRaises(ValueError):
            replace(
                self.confirmed(),
                evidence=(TEST,)
            ).validate()

    def test_reused_evidence_rejected(self):

        duplicate = EvidenceRef(
            "duplicate", TEST.sha256, "control"
        )

        with self.assertRaises(ValueError):
            replace(
                self.confirmed(),
                evidence=(TEST, duplicate)
            ).validate()

    def test_unknown_confirmation_class(self):

        with self.assertRaises(ValueError):
            replace(
                self.confirmed(),
                finding_class="unknown"
            ).validate()

    def test_manual_requires_question(self):

        with self.assertRaises(ValueError):
            replace(
                self.base(),
                state=FindingState.NEEDS_MANUAL
            ).validate()

    def test_valid_manual(self):

        self.assertTrue(
            replace(
                self.base(),
                state=FindingState.NEEDS_MANUAL,
                rationale="Verify expected account permissions"
            ).validate()
        )

    def test_false_positive_requires_review(self):

        with self.assertRaises(ValueError):
            replace(
                self.base(),
                state=FindingState.FALSE_POSITIVE,
                rationale="Not a vulnerability"
            ).validate()

    def test_valid_false_positive(self):

        self.assertTrue(
            replace(
                self.base(),
                state=FindingState.FALSE_POSITIVE,
                evidence=(OBS, REVIEW),
                rationale="Behavior explicitly authorized"
            ).validate()
        )

    def test_header_not_confirmed_as_exploit(self):

        with self.assertRaises(ValueError):
            replace(
                self.confirmed(),
                finding_class="missing_header"
            ).validate()

    def test_severity_separate_from_state(self):

        item = replace(
            self.base(),
            severity="high",
            confidence="low"
        )

        self.assertEqual(
            item.state, FindingState.OBSERVED
        )

        self.assertTrue(item.validate())

    def test_json_export(self):

        result = json.loads(
            json.dumps(self.confirmed().to_dict())
        )

        self.assertEqual(
            result["state"], "CONFIRMED"
        )

        self.assertEqual(len(result["evidence"]), 2)


if __name__ == "__main__":
    unittest.main()
