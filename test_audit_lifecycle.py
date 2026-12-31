import unittest
import tempfile
import json

from pathlib import Path
from core.audit import (
    AuditLog, AuditError, canonical_hash
)


class LifecycleTests(unittest.TestCase):

    def setUp(self):

        self.tmp = tempfile.TemporaryDirectory()

        self.path = Path(
            self.tmp.name
        ) / "audit.jsonl"

        self.log = AuditLog(
            self.path, "LIFECYCLE-001"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def event(self, event, number=1, url=None):

        return self.log.append(
            event,
            method="GET",
            url=url or "https://example.invalid/app",
            request_number=number,
            status=200 if event == "RESPONSE_RECEIVED" else None
        )

    def complete_request(self, number=1):

        self.event("REQUEST_RESERVED", number)
        self.event("REQUEST_SENT", number)
        self.event("RESPONSE_RECEIVED", number)

    def test_valid_lifecycle(self):

        self.complete_request()

        self.assertEqual(
            self.log.verify_lifecycle()["requests"], 1
        )

    def test_send_without_reservation(self):

        self.event("REQUEST_SENT")

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_response_without_send(self):

        self.event("REQUEST_RESERVED")
        self.event("RESPONSE_RECEIVED")

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_duplicate_send(self):

        self.event("REQUEST_RESERVED")
        self.event("REQUEST_SENT")
        self.event("REQUEST_SENT")

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_denied_request_processed(self):

        self.log.append(
            "REQUEST_DENIED",
            request_number=1,
            reason="SCOPE_DENIED"
        )

        self.event("REQUEST_RESERVED")

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_terminal_stop(self):

        self.log.append("ASSESSMENT_STOPPED")
        self.complete_request()

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_changed_destination(self):

        self.event("REQUEST_RESERVED")

        self.event(
            "REQUEST_SENT",
            url="https://example.invalid/other"
        )

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_unfinished_request(self):

        self.event("REQUEST_RESERVED")

        with self.assertRaises(AuditError):
            self.log.verify_lifecycle()

    def test_failed_request(self):

        self.event("REQUEST_RESERVED")
        self.event("REQUEST_FAILED")

        result = self.log.verify_lifecycle()

        self.assertEqual(result["unfinished"], [])

    def test_https_scheme(self):

        record = self.event("REQUEST_RESERVED")

        self.assertEqual(
            record["target"]["scheme"], "https"
        )

    def test_http_scheme(self):

        record = self.event(
            "REQUEST_RESERVED",
            url="http://example.invalid/app"
        )

        self.assertEqual(
            record["target"]["scheme"], "http"
        )

    def test_unsupported_schema(self):

        self.event("REQUEST_RESERVED")

        record = json.loads(self.path.read_text())
        record.pop("hash")
        record["schema_version"] = "9.9"
        record["hash"] = canonical_hash(record)

        self.path.write_text(
            json.dumps(record) + "\n"
        )

        with self.assertRaises(AuditError):
            self.log.verify()

    def test_malformed_json(self):

        self.path.write_text("{invalid json}\n")

        with self.assertRaisesRegex(
            AuditError, "Malformed audit JSON"
        ):
            self.log.verify()

    def test_incomplete_record(self):

        self.event("REQUEST_RESERVED")

        content = self.path.read_text()

        self.path.write_text(content.rstrip("\n"))

        with self.assertRaisesRegex(
            AuditError, "Incomplete audit record"
        ):
            self.log.verify()


if __name__ == "__main__":
    unittest.main()
