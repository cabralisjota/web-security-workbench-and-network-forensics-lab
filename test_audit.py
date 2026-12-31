import unittest
import tempfile
import json

from pathlib import Path
from core.audit import AuditLog, AuditError


class AuditTests(unittest.TestCase):

    def setUp(self):

        self.tmp = tempfile.TemporaryDirectory()

        self.path = Path(
            self.tmp.name
        ) / "audit.jsonl"

        self.log = AuditLog(
            self.path, "SYNTHETIC-001"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def event(self):

        return self.log.append(
            "REQUEST_RESERVED",
            method="GET",
            url="https://example.invalid/app",
            request_number=1
        )

    def test_event_registration(self):

        record = self.event()
        self.assertEqual(record["sequence"], 1)

    def test_hash_chain(self):

        first = self.event()
        second = self.event()

        self.assertEqual(
            second["previous_hash"],
            first["hash"]
        )

    def test_verified_checkpoint(self):

        self.event()
        self.event()

        self.assertEqual(
            self.log.verify()["count"], 2
        )

    def test_reopen_existing_log(self):

        self.event()

        reopened = AuditLog(
            self.path, "SYNTHETIC-001"
        )

        self.assertEqual(
            reopened.verify()["count"], 1
        )

    def test_modified_record_rejected(self):

        self.event()

        record = json.loads(
            self.path.read_text()
        )

        record["event"] = "REQUEST_DENIED"

        self.path.write_text(
            json.dumps(record) + "\n"
        )

        with self.assertRaises(AuditError):
            self.log.verify()

    def test_deleted_middle_record(self):

        for _ in range(3):
            self.event()

        lines = self.path.read_text().splitlines()

        self.path.write_text(
            lines[0] + "\n" + lines[2] + "\n"
        )

        with self.assertRaises(AuditError):
            self.log.verify()

    def test_reordered_records(self):

        self.event()
        self.event()

        lines = self.path.read_text().splitlines()

        self.path.write_text(
            "\n".join(reversed(lines)) + "\n"
        )

        with self.assertRaises(AuditError):
            self.log.verify()

    def test_truncated_chain_checkpoint(self):

        self.event()
        self.event()

        trusted = self.log.verify()

        lines = self.path.read_text().splitlines()

        self.path.write_text(lines[0] + "\n")

        with self.assertRaises(AuditError):
            self.log.verify(expected=trusted)

    def test_sensitive_url_data_removed(self):

        self.log.append(
            "REQUEST_RESERVED",
            method="GET",
            request_number=1,
            url=(
                "https://alice:fakepassword@"
                "example.invalid/private-token"
                "?secret=fakecredential"
            )
        )

        content = self.path.read_text()

        for value in (
            "alice", "fakepassword",
            "private-token", "fakecredential"
        ):
            self.assertNotIn(value, content)

    def test_unknown_event_rejected(self):

        with self.assertRaises(AuditError):
            self.log.append("UNKNOWN_EVENT")

    def test_invalid_method_rejected(self):

        with self.assertRaises(AuditError):
            self.log.append(
                "REQUEST_RESERVED", method="POST"
            )

    def test_response_status_required(self):

        with self.assertRaises(AuditError):
            self.log.append(
                "RESPONSE_RECEIVED",
                method="GET",
                url="https://example.invalid/app",
                request_number=1
            )

    def test_denied_request_recorded(self):

        record = self.log.append(
            "REQUEST_DENIED",
            reason="SCOPE_DENIED"
        )

        self.assertEqual(
            record["event"], "REQUEST_DENIED"
        )

    def test_assessment_mismatch(self):

        self.event()

        other = AuditLog(
            self.path, "OTHER-ASSESSMENT"
        )

        with self.assertRaises(AuditError):
            other.verify()


if __name__ == "__main__":
    unittest.main()
