import gzip
import json
import tempfile
import unittest

from pathlib import Path
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler

from labs.tls_support import local_https
from core.assessment import Assessment
from core.evidence import EvidenceRef
from core.scope import ScopeError

SECRET = "fictional-sql-secret-873921"

CASES = [
    (500, "text/html",
     "<p>ORA-00933: SQL command not properly ended "
     + SECRET + "</p>",
     "INDICATOR", None),

    (200, "application/json",
     json.dumps({
         "error": "ERROR: syntax error at or near",
         "password": SECRET
     }),
     "INDICATOR", None),

    (500, "application/xml",
     "<error><message>SQLite3::SQLException "
     + SECRET + "</message></error>",
     "INDICATOR", None),

    (500, "text/plain",
     "You have an error in your SQL syntax " + SECRET,
     "INDICATOR", None),

    (200, "text/html",
     "<h1>Documentation</h1>"
     "<code>ORA-00933</code>",
     "NO_FINDING", None),

    (200, "text/html",
     "<p>ORA-00933</p>",
     "NEEDS_MANUAL", None),

    (500, "application/json",
     gzip.compress(
         json.dumps({"error": SECRET}).encode()
     ),
     "NEEDS_MANUAL", "gzip"),

    (302, "text/html",
     "<p>ORA-00933</p>",
     "NEEDS_MANUAL", None),

    (500, "text/plain",
     "ORA-00933 " + SECRET + "x" * 32768,
     "NEEDS_MANUAL", None)
]


class Target(BaseHTTPRequestHandler):

    def do_GET(self):

        status, mime, body, expected, encoding = (
            CASES[int(self.path.strip("/"))]
        )

        if isinstance(body, str):
            body = body.encode()

        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))

        if encoding:
            self.send_header("Content-Encoding", encoding)

        self.end_headers()

        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def scope(base):

    now = datetime.now(timezone.utc)

    return {
        "assessment_id": "SQL-INTEGRATION",
        "mode": "training",
        "authorized_by": "Synthetic lab owner",
        "authorization_reference": "LOCAL-SQL-LAB",
        "origin": base,
        "start_utc": now.isoformat(),
        "end_utc": (
            now + timedelta(minutes=10)
        ).isoformat(),
        "allowed_paths": ["/"],
        "excluded_paths": ["/private"],
        "methods": ["GET"],
        "max_requests": 1,
        "min_interval_seconds": 1,
        "allow_body_structure": True,
        "allow_sql_error_indicators": True
    }


class SQLIntegrationTests(unittest.TestCase):

    def test_https_cases(self):

        with local_https(Target) as (base, context):

            base = base.replace("127.0.0.1", "localhost")

            with tempfile.TemporaryDirectory() as directory:

                for i, case in enumerate(CASES):

                    with self.subTest(case=i):

                        a = Assessment(
                            scope(base),
                            Path(directory) / str(i),
                            lab_context=context,
                            body_mode="sql_error"
                        )

                        report = a.run_one(
                            base + "/" + str(i)
                        )

                        obs = report["body_observation"]

                        self.assertEqual(
                            obs["detector_state"], case[3]
                        )

                        self.assertFalse(
                            obs["vulnerability_confirmed"]
                        )

                        self.assertFalse(
                            obs["raw_body_retained"]
                        )

                        findings = [
                            f for f in report["findings"]
                            if f["finding_class"]
                            == "sql_error_disclosure"
                        ]

                        self.assertEqual(
                            len(findings),
                            int(case[3] == "INDICATOR")
                        )

                        for finding in findings:
                            self.assertEqual(
                                finding["state"], "INDICATOR"
                            )

                        a.audit.verify_lifecycle(
                            expected=report["audit"]["checkpoint"]
                        )

                        a.evidence.verify(EvidenceRef(
                            evidence_id=report["evidence_id"],
                            sha256=report["evidence_sha256"],
                            role="observation"
                        ))

                        self.assertEqual(a.gate.used, 1)

                        for file in a.output.rglob("*"):
                            if file.is_file():
                                self.assertNotIn(
                                    SECRET.encode(),
                                    file.read_bytes()
                                )

                        print("HTTPS case", i, "PASS")

    def test_authorization_required(self):

        with tempfile.TemporaryDirectory() as directory:

            doc = scope("https://localhost:8443")

            for flag in (
                "allow_body_structure",
                "allow_sql_error_indicators"
            ):
                denied = doc.copy()
                denied.pop(flag)

                with self.assertRaises(ScopeError):
                    Assessment(
                        denied,
                        Path(directory) / flag,
                        body_mode="sql_error"
                    )


if __name__ == "__main__":
    unittest.main()
