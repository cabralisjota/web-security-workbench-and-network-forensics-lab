import unittest
import tempfile
import hashlib
import json

from pathlib import Path
from dataclasses import replace

from core.evidence import (
    EvidenceStore, EvidenceError
)

from core.findings import (
    Finding, FindingState, EvidenceRef
)


class EvidenceTests(unittest.TestCase):

    def setUp(self):

        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

        self.source = self.root / "sample.txt"

        self.source.write_bytes(
            b"synthetic network forensic evidence"
        )

        self.store = EvidenceStore(
            self.root / "evidence"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def register(self):

        return self.store.register(
            self.source,
            "observation",
            "network_forensics"
        )

    def test_registration(self):

        ref = self.register()
        result = self.store.verify(ref)

        self.assertEqual(
            result["source_module"], "network_forensics"
        )

    def test_correct_sha256(self):

        ref = self.register()

        expected = hashlib.sha256(
            self.source.read_bytes()
        ).hexdigest()

        self.assertEqual(ref.sha256, expected)

    def test_correct_size(self):

        result = self.store.verify(self.register())

        self.assertEqual(
            result["size_bytes"],
            self.source.stat().st_size
        )

    def test_unique_evidence_ids(self):

        self.assertNotEqual(
            self.register().evidence_id,
            self.register().evidence_id
        )

    def test_acquisition_timestamp(self):

        record = self.store.verify(self.register())

        self.assertTrue(
            record["acquired_utc"].endswith("+00:00")
        )

    def test_modified_evidence_rejected(self):

        ref = self.register()

        _, payload, _ = self.store.paths(
            ref.evidence_id
        )

        payload.write_bytes(b"tampered evidence")

        with self.assertRaises(EvidenceError):
            self.store.verify(ref)

    def test_missing_evidence_rejected(self):

        ref = self.register()

        _, payload, _ = self.store.paths(
            ref.evidence_id
        )

        payload.unlink()

        with self.assertRaises(EvidenceError):
            self.store.verify(ref)

    def test_modified_manifest_rejected(self):

        ref = self.register()

        _, _, manifest = self.store.paths(
            ref.evidence_id
        )

        record = json.loads(manifest.read_text())
        record["sha256"] = "0" * 64

        manifest.write_text(json.dumps(record))

        with self.assertRaises(EvidenceError):
            self.store.verify(ref)

    def test_wrong_role_rejected(self):

        ref = replace(
            self.register(), role="control"
        )

        with self.assertRaises(EvidenceError):
            self.store.verify(ref)

    def test_path_traversal_rejected(self):

        ref = EvidenceRef(
            "../outside",
            "a" * 64,
            "observation"
        )

        with self.assertRaises(EvidenceError):
            self.store.verify(ref)

    def test_original_change_preserves_copy(self):

        ref = self.register()

        self.source.write_bytes(b"changed source")

        result = self.store.verify(ref)

        self.assertEqual(
            result["sha256"], ref.sha256
        )

    def test_finding_evidence_link(self):

        ref = self.register()

        finding = Finding(
            title="Synthetic network observation",
            source_module="network_forensics",
            finding_class="network_traffic",
            claim_type="forensic_observation",
            state=FindingState.OBSERVED,
            evidence=(ref,)
        )

        verified = self.store.verify_finding(finding)

        self.assertEqual(len(verified), 1)

    def test_unregistered_finding_rejected(self):

        ref = EvidenceRef(
            "EV-" + "a" * 32,
            "b" * 64,
            "observation"
        )

        finding = Finding(
            title="Unregistered observation",
            source_module="network_forensics",
            finding_class="network_traffic",
            claim_type="forensic_observation",
            state=FindingState.OBSERVED,
            evidence=(ref,)
        )

        with self.assertRaises(EvidenceError):
            self.store.verify_finding(finding)


if __name__ == "__main__":
    unittest.main()
