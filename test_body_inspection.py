import io
import json
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler

from core.body_inspection import (
    inspect_response,
    inspect_html,
    inspect_json,
    validate_limit,
    BodyInspectionError
)

from core.assessment import Assessment
from core.scope import ScopeError
from core.findings import EvidenceRef
from labs.tls_support import local_https


class Response:

    def __init__(
        self,
        body,
        headers,
        status=200
    ):

        self.stream = io.BytesIO(body)
        self.headers = headers
        self.status = status
        self.reads = 0

    def getheaders(self):

        return self.headers

    def read1(self, size):

        self.reads += 1

        return self.stream.read(size)


class BodyTests(unittest.TestCase):

    def html(self, text):

        return inspect_response(
            Response(
                text.encode(),
                [("Content-Type", "text/html")]
            )
        )

    def test_observed_not_confirmed(self):

        r = self.html("<form></form>")

        self.assertEqual(
            r["finding_state"], "OBSERVED"
        )

        self.assertFalse(
            r["vulnerability_confirmed"]
        )

    def test_default_form_method(self):

        r = self.html("<form></form>")

        self.assertEqual(
            r["structure"]["get_forms"], 1
        )

    def test_real_password_form(self):

        r = self.html(
            '<form method="post">'
            '<input type="password">'
            '</form>'
        )

        self.assertEqual(
            r["structure"]["password_inputs"], 1
        )

        self.assertEqual(
            r["structure"]["post_forms"], 1
        )

    def test_comment_near_miss(self):

        r = self.html(
            '<!-- <form><input type="password">'
            '</form> -->'
        )

        self.assertEqual(
            r["structure"]["forms"], 0
        )

    def test_escaped_markup_near_miss(self):

        r = self.html(
            "&lt;form&gt;&lt;input&gt;"
        )

        self.assertEqual(
            r["structure"]["forms"], 0
        )

    def test_textarea_near_miss(self):

        r = self.html(
            "<textarea><form></form></textarea>"
        )

        self.assertEqual(
            r["structure"]["forms"], 0
        )

    def test_json_structure(self):

        r = inspect_json(
            '{"data":[1,2],"ok":true}'
        )

        self.assertEqual(r["objects"], 1)
        self.assertEqual(r["arrays"], 1)
        self.assertEqual(r["properties"], 2)

    def test_json_secrets_not_retained(self):

        secrets = {
            "password": "fake-password-739",
            "api_key": "fake-sk-key-739",
            "email": "fictional@example.test",
            "session": "session-fixture-739",
            "uuid": "12345678-1234-1234-1234-123456789012",
            "asset": "ZmljdGlvbmFsLWFzc2V0"
        }

        response = Response(
            json.dumps(secrets).encode(),
            [("Content-Type", "application/json")]
        )

        output = json.dumps(
            inspect_response(response)
        )

        for value in secrets.values():
            self.assertNotIn(value, output)

        for name in secrets.keys():
            self.assertNotIn(
                '"' + name + '"',
                output
            )

    def test_html_values_not_retained(self):

        r = self.html(
            '<input value="fake-secret-739">'
            '<script src="/fake-token-739"></script>'
            '<a href="/private-739">private-text-739</a>'
        )

        content = json.dumps(r)

        for value in (
            "fake-secret-739",
            "fake-token-739",
            "private-739",
            "private-text-739"
        ):

            self.assertNotIn(value, content)

    def test_deterministic_projection(self):

        a = inspect_json(
            '{"secret":"first-secret"}'
        )

        b = inspect_json(
            '{"secret":"second-secret"}'
        )

        self.assertEqual(a, b)

    def test_password_hint_no_vulnerability(self):

        r = inspect_response(
            Response(
                b'{"password_hint":"fictional"}',
                [("Content-Type", "application/json")]
            )
        )

        self.assertFalse(
            r["vulnerability_confirmed"]
        )

    def test_malformed_json(self):

        r = inspect_response(
            Response(
                b'{"broken":',
                [("Content-Type", "application/json")]
            )
        )

        self.assertEqual(r["status"], "PARSE_ERROR")
        self.assertIsNone(r["finding_state"])

    def test_duplicate_json(self):

        with self.assertRaises(ValueError):

            inspect_json('{"a":1,"a":2}')

    def test_declared_size_limit(self):

        response = Response(
            b"x",
            [
                ("Content-Type", "text/html"),
                ("Content-Length", "100000")
            ]
        )

        r = inspect_response(response)

        self.assertEqual(
            r["status"], "SKIPPED_SIZE_LIMIT"
        )

        self.assertEqual(response.reads, 0)

    def test_streaming_size_limit(self):

        response = Response(
            b"x" * 100,
            [("Content-Type", "text/html")]
        )

        self.assertEqual(
            inspect_response(
                response, limit=20
            )["status"],
            "SKIPPED_SIZE_LIMIT"
        )

    def test_compression_blocked(self):

        response = Response(
            b"compressed",
            [
                ("Content-Type", "text/html"),
                ("Content-Encoding", "gzip")
            ]
        )

        self.assertEqual(
            inspect_response(response)["status"],
            "SKIPPED_CONTENT_ENCODING"
        )

        self.assertEqual(response.reads, 0)

    def test_unsupported_type(self):

        r = inspect_response(
            Response(
                b"image",
                [("Content-Type", "image/png")]
            )
        )

        self.assertEqual(
            r["status"], "SKIPPED_UNSUPPORTED_TYPE"
        )

    def test_incomplete_length(self):

        r = inspect_response(
            Response(
                b"short",
                [
                    ("Content-Type", "text/html"),
                    ("Content-Length", "20")
                ]
            )
        )

        self.assertEqual(
            r["status"], "INCOMPLETE_LENGTH"
        )

    def test_ambiguous_length(self):

        r = inspect_response(
            Response(
                b"body",
                [
                    ("Content-Type", "text/html"),
                    ("Content-Length", "4"),
                    ("Transfer-Encoding", "chunked")
                ]
            )
        )

        self.assertEqual(
            r["status"], "SKIPPED_AMBIGUOUS_LENGTH"
        )

    def test_head_skipped(self):

        response = Response(
            b"body",
            [("Content-Type", "text/html")]
        )

        self.assertEqual(
            inspect_response(
                response, method="HEAD"
            )["status"],
            "SKIPPED_HEAD"
        )

        self.assertEqual(response.reads, 0)

    def test_invalid_limit(self):

        with self.assertRaises(
            BodyInspectionError
        ):

            validate_limit(1000000)


class LocalTarget(BaseHTTPRequestHandler):

    def do_GET(self):

        body = (
            b'<form method="post">'
            b'<input type="password" '
            b'value="fictional-secret-739">'
            b'</form>'
        )

        self.send_response(200)

        self.send_header(
            "Content-Type", "text/html"
        )

        self.send_header(
            "Content-Length", str(len(body))
        )

        self.end_headers()

        self.wfile.write(body)

    def log_message(self, *args):

        pass


class IntegrationTests(unittest.TestCase):

    def test_real_https_privacy(self):

        with tempfile.TemporaryDirectory() as tmp:

            root = Path(tmp)

            with local_https(LocalTarget) as (
                base, context
            ):

                base = base.replace(
                    "127.0.0.1",
                    "localhost"
                )

                now = datetime.now(timezone.utc)

                scope = {
                    "assessment_id": "BODY-VALIDATION",
                    "mode": "training",
                    "authorized_by": "Lab operator",
                    "authorization_reference":
                        "Local privacy validation",
                    "origin": base,

                    "start_utc": (
                        now - timedelta(minutes=1)
                    ).isoformat(),

                    "end_utc": (
                        now + timedelta(minutes=5)
                    ).isoformat(),

                    "allowed_paths": ["/"],
                    "excluded_paths": [],
                    "methods": ["GET"],
                    "max_requests": 1,
                    "min_interval_seconds": 1
                }

                with self.assertRaises(ScopeError):

                    Assessment(
                        scope,
                        root / "denied",
                        context,
                        body_mode="structure"
                    )

                baseline = Assessment(
                    scope,
                    root / "baseline",
                    context
                )

                original = baseline.run_one(base + "/")

                self.assertEqual(
                    original["body_observation"]["status"],
                    "DISABLED"
                )

                scope["allow_body_structure"] = True

                assessment = Assessment(
                    scope,
                    root / "inspection",
                    context,
                    body_mode="structure"
                )

                report = assessment.run_one(base + "/")

                observation = report["body_observation"]

                self.assertEqual(
                    observation["status"], "INSPECTED"
                )

                self.assertEqual(
                    observation["finding_state"],
                    "OBSERVED"
                )

                self.assertFalse(
                    observation["vulnerability_confirmed"]
                )

                self.assertEqual(
                    observation["structure"]["password_inputs"],
                    1
                )

                self.assertEqual(
                    assessment.gate.used, 1
                )

                assessment.audit.verify_lifecycle(
                    expected=report["audit"]["checkpoint"]
                )

                ref = EvidenceRef(
                    evidence_id=report["evidence_id"],
                    sha256=report["evidence_sha256"],
                    role="observation"
                )

                assessment.evidence.verify(ref)

                for file in root.rglob("*"):

                    if file.is_file():

                        self.assertNotIn(
                            b"fictional-secret-739",
                            file.read_bytes()
                        )


if __name__ == "__main__":
    unittest.main()

