import json
import gzip
import base64
import hashlib
import tempfile
import unittest

from pathlib import Path
from http.server import BaseHTTPRequestHandler

from core.assessment import Assessment
from core.evidence import EvidenceRef
from labs.tls_support import local_https
from test_sql_error_integration import scope

SECRET = "fictional-sql-privacy-canary-928173"

CASES = [
    ("json_secret_key",
     json.dumps({
         "error": "ORA-00933",
         SECRET: SECRET
     }),
     "application/json", 200, "INDICATOR", None, 0),

    ("html_attribute",
     f'<div {SECRET}="{SECRET}">ORA-00933</div>',
     "text/html", 500, "INDICATOR", None, 0),

    ("hidden_content",
     f'<!-- {SECRET} -->'
     f'<script>ORA-00933 {SECRET}</script>'
     '<p>Normal response</p>',
     "text/html", 200, "NO_FINDING", None, 0),

    ("plaintext_secret",
     "ORA-00933 " + SECRET,
     "text/plain", 500, "INDICATOR", None, 0),

    ("xml_fault_secret",
     f'<Fault><faultstring>ORA-00933 {SECRET}'
     '</faultstring></Fault>',
     "application/xml", 500, "INDICATOR", None, 0),

    ("malformed_json",
     '{"error":"ORA-00933 ' + SECRET,
     "application/json", 500, "NEEDS_MANUAL", None, 0),

    ("duplicate_json_keys",
     '{"error":"ORA-00933","error":"' + SECRET + '"}',
     "application/json", 500, "NEEDS_MANUAL", None, 0),

    ("incomplete_content_length",
     "ORA-00933 " + SECRET,
     "text/plain", 500, "NEEDS_MANUAL", None, 100),

    ("compressed_content",
     gzip.compress(
         ("ORA-00933 " + SECRET).encode()
     ),
     "text/plain", 500, "NEEDS_MANUAL", "gzip", 0),

    ("oversized_content",
     "ORA-00933 " + SECRET + "A" * 32768,
     "text/plain", 500, "NEEDS_MANUAL", None, 0),

    ("xml_declaration",
     '<!DOCTYPE root><root><error>ORA-00933 '
     + SECRET + '</error></root>',
     "application/xml", 500, "NEEDS_MANUAL", None, 0),

    ("partial_http_response",
     "ORA-00933 " + SECRET,
     "text/plain", 206, "NEEDS_MANUAL", None, 0)
]


class Target(BaseHTTPRequestHandler):

    def do_GET(self):

        name, body, mime, status, expected, enc, extra = (
            CASES[int(self.path.strip("/"))]
        )

        if isinstance(body, str):
            body = body.encode()

        self.send_response(status)
        self.send_header("Content-Type", mime)

        self.send_header(
            "Content-Length", str(len(body) + extra)
        )

        self.send_header(
            "Set-Cookie", "session=" + SECRET
        )

        self.send_header("Connection", "close")

        if enc:
            self.send_header("Content-Encoding", enc)

        self.end_headers()

        try:
            self.wfile.write(body)
        except OSError:
            pass

        self.close_connection = True

    def log_message(self, *args):
        pass


class SQLPrivacyTests(unittest.TestCase):

    def test_privacy_cases(self):

        raw_secret = SECRET.encode()

        forbidden = [
            raw_secret,
            raw_secret[:16],
            raw_secret[-16:],
            base64.b64encode(raw_secret),
            base64.urlsafe_b64encode(raw_secret),
            raw_secret.hex().encode()
        ]

        with local_https(Target) as (base, context):

            base = base.replace("127.0.0.1", "localhost")

            with tempfile.TemporaryDirectory() as tmp:

                for i, case in enumerate(CASES):

                    with self.subTest(case=case[0]):

                        doc = scope(base)
                        doc["assessment_id"] = f"SQL-PRIVACY-{i}"

                        a = Assessment(
                            doc,
                            Path(tmp) / str(i),
                            lab_context=context,
                            body_mode="sql_error"
                        )

                        report = a.run_one(
                            base + "/" + str(i)
                        )

                        obs = report["body_observation"]

                        self.assertEqual(
                            obs["detector_state"], case[4]
                        )

                        self.assertFalse(
                            obs["raw_body_retained"]
                        )

                        self.assertFalse(
                            obs["vulnerability_confirmed"]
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

                        body = case[1]

                        if isinstance(body, str):
                            body = body.encode()

                        raw_hash = hashlib.sha256(
                            body
                        ).hexdigest().encode()

                        for file in a.output.rglob("*"):

                            if file.is_file():

                                data = file.read_bytes().lower()

                                self.assertFalse(any(
                                    value.lower() in data
                                    for value in forbidden + [raw_hash]
                                ))

                        print("PASS:", case[0], flush=True)


if __name__ == "__main__":
    unittest.main()
