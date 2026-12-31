import unittest
import socket
import errno
import json

from unittest.mock import patch
from core.dual_stack import Destination
import tempfile
import ssl

from pathlib import Path
from datetime import datetime, timedelta, timezone

from http.server import BaseHTTPRequestHandler

from labs.tls_support import local_https
from core.assessment import Assessment
from core.scope import ScopeError


class LocalTarget(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path == "/redirect":

            self.send_response(302)
            self.send_header("Location", "/fixed")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self.send_response(200)

        if self.path == "/fixed":

            self.send_header(
                "Content-Security-Policy", "default-src 'none'"
            )
            self.send_header(
                "X-Content-Type-Options", "nosniff"
            )
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Strict-Transport-Security", "max-age=31536000"
            )

        self.send_header(
            "Set-Cookie", "session=fictional-secret"
        )

        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class AssessmentTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.server = local_https(LocalTarget)
        base, cls.context = cls.server.__enter__()

        cls.base = base.replace(
            "127.0.0.1", "localhost"
        )

    @classmethod
    def tearDownClass(cls):

        cls.server.__exit__(None, None, None)

    def setUp(self):

        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

        now = datetime.now(timezone.utc)

        self.doc = {
            "assessment_id": "INTEGRATION-001",
            "mode": "training",
            "authorized_by": "Fictional lab owner",
            "authorization_reference": "LOCAL-LAB",
            "origin": self.base,
            "start_utc": (
                now - timedelta(minutes=1)
            ).isoformat(),
            "end_utc": (
                now + timedelta(minutes=10)
            ).isoformat(),
            "allowed_paths": ["/"],
            "excluded_paths": ["/private"],
            "methods": ["GET"],
            "max_requests": 1,
            "min_interval_seconds": 1
        }

    def tearDown(self):
        self.tmp.cleanup()

    def assessment(self):

        return Assessment(
            self.doc,
            self.root / "run",
            self.context
        )

    def test_weak_configuration(self):

        report = self.assessment().run_one(
            self.base + "/weak"
        )

        self.assertEqual(report["response_status"], 200)
        self.assertEqual(len(report["findings"]), 5)

        self.assertTrue(
            all(f["state"] == "OBSERVED"
                for f in report["findings"])
        )

    def test_fixed_configuration(self):

        report = self.assessment().run_one(
            self.base + "/fixed"
        )

        self.assertEqual(len(report["findings"]), 0)

    def test_integrated_audit_lifecycle(self):

        report = self.assessment().run_one(
            self.base + "/weak"
        )

        self.assertEqual(
            report["audit"]["checkpoint"]["count"],
            3 + 2 * report["transport"]["connection_attempts"]
        )

        self.assertEqual(
            report["audit"]["unfinished"], []
        )

    def test_integrated_fallback(self):

        assessment = self.assessment()

        original_connect = socket.create_connection
        calls = []

        def connect(address, *args, **kwargs):

            calls.append(address)

            if len(calls) == 1:

                raise OSError(
                    errno.ENETUNREACH,
                    "Synthetic network failure"
                )

            return original_connect(
                address, *args, **kwargs
            )

        with patch(
            "core.dual_stack.resolve_candidates",
            return_value=[
                Destination("::1", 6),
                Destination("127.0.0.1", 4)
            ]
        ), patch(
            "socket.create_connection",
            side_effect=connect
        ):

            report = assessment.run_one(
                self.base + "/weak"
            )

        self.assertEqual(
            report["response_status"], 200
        )

        self.assertEqual(
            report["transport"]["connection_attempts"],
            2
        )

        self.assertEqual(
            report["transport"]["ip_version"], 4
        )

        self.assertEqual(assessment.gate.used, 1)

        records = [
            json.loads(line)
            for line in (
                assessment.output / "audit.jsonl"
            ).read_text().splitlines()
        ]

        events = [record["event"] for record in records]

        self.assertEqual(events, [
            "REQUEST_RESERVED",
            "CONNECTION_ATTEMPT",
            "CONNECTION_FAILED",
            "CONNECTION_ATTEMPT",
            "CONNECTION_VERIFIED",
            "REQUEST_SENT",
            "RESPONSE_RECEIVED"
        ])

    def test_all_routes_fail(self):

        assessment = self.assessment()

        with patch(
            "socket.create_connection",
            side_effect=OSError(
                errno.ENETUNREACH,
                "Synthetic network failure"
            )
        ):

            with self.assertRaises(OSError):

                assessment.run_one(
                    self.base + "/weak"
                )

        records = [
            json.loads(line)
            for line in (
                assessment.output / "audit.jsonl"
            ).read_text().splitlines()
        ]

        events = [record["event"] for record in records]

        self.assertNotIn("REQUEST_SENT", events)
        self.assertEqual(events[-1], "REQUEST_FAILED")

        self.assertEqual(
            assessment.audit.verify_lifecycle()["unfinished"],
            []
        )

        self.assertEqual(assessment.gate.used, 1)

    def test_stopped_reservation_rejected(self):

        assessment = self.assessment()

        reservation = assessment.gate.reserve(
            "GET", self.base + "/weak"
        )

        assessment.gate.stop()

        with self.assertRaises(ScopeError):
            assessment.gate.check_reserved(reservation)

    def test_evidence_manifest_exists(self):

        report = self.assessment().run_one(
            self.base + "/weak"
        )

        manifest = (
            self.root / "run" / "evidence"
            / report["evidence_id"] / "manifest.json"
        )

        self.assertTrue(manifest.is_file())

    def test_excluded_request_denied(self):

        assessment = self.assessment()

        with self.assertRaises(ScopeError):
            assessment.run_one(self.base + "/private")

        self.assertEqual(
            assessment.audit.verify()["count"], 1
        )

    def test_redirect_not_followed(self):

        report = self.assessment().run_one(
            self.base + "/redirect"
        )

        self.assertEqual(report["response_status"], 302)
        self.assertEqual(len(report["findings"]), 0)

    def test_cookie_secret_not_preserved(self):

        assessment = self.assessment()

        assessment.run_one(self.base + "/weak")

        for file in (self.root / "run").rglob("*"):

            if file.is_file():

                self.assertNotIn(
                    b"fictional-secret",
                    file.read_bytes()
                )

    def test_untrusted_certificate_rejected(self):

        assessment = Assessment(
            self.doc, self.root / "run"
        )

        with self.assertRaises(ssl.SSLError):
            assessment.run_one(self.base + "/weak")

        result = assessment.audit.verify_lifecycle()

        self.assertEqual(result["unfinished"], [])

    def test_website_mode_cannot_access_localhost(self):

        self.doc["mode"] = "website_assessment"

        with self.assertRaises(ScopeError):
            self.assessment()


if __name__ == "__main__":
    unittest.main()
