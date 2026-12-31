import unittest

from datetime import datetime, timezone

from core.scope import ScopeGate, ScopeError


class ScopeTests(unittest.TestCase):

    def setUp(self):

        self.tick = 100.0

        self.now = datetime(
            2030, 1, 1, 12, 0,
            tzinfo=timezone.utc
        )

        self.doc = {
            "assessment_id": "SYNTHETIC-001",
            "authorized_by": "Fictional lab owner",
            "authorization_reference": "LAB-SCOPE-001",
            "origin": "https://example.invalid",
            "start_utc": "2030-01-01T11:00:00+00:00",
            "end_utc": "2030-01-01T13:00:00+00:00",
            "allowed_paths": ["/app"],
            "excluded_paths": ["/app/admin"],
            "methods": ["GET", "HEAD"],
            "max_requests": 2,
            "min_interval_seconds": 1
        }

        self.gate = self.new_gate()

    def new_gate(self):

        return ScopeGate(
            self.doc,
            now=lambda: self.now,
            monotonic=lambda: self.tick
        )

    def request(self, path="/app", method="GET"):

        return self.gate.reserve(
            method,
            "https://example.invalid" + path
        )

    def test_approved_request(self):
        self.assertEqual(
            self.request()["request_number"], 1
        )

    def test_missing_authorization(self):

        self.doc["authorized_by"] = ""

        with self.assertRaises(ScopeError):
            self.new_gate()

    def test_external_domain(self):

        with self.assertRaises(ScopeError):
            self.gate.reserve(
                "GET", "https://other.invalid/app"
            )

    def test_unapproved_port(self):

        with self.assertRaises(ScopeError):
            self.gate.reserve(
                "GET", "https://example.invalid:8443/app"
            )

    def test_http_downgrade(self):

        with self.assertRaises(ScopeError):
            self.gate.reserve(
                "GET", "http://example.invalid/app"
            )

    def test_excluded_path(self):

        with self.assertRaises(ScopeError):
            self.request("/app/admin/users")

    def test_unapproved_path(self):

        with self.assertRaises(ScopeError):
            self.request("/other")

    def test_path_prefix_confusion(self):

        with self.assertRaises(ScopeError):
            self.request("/application")

    def test_path_traversal(self):

        with self.assertRaises(ScopeError):
            self.request("/app/../admin")

    def test_encoded_path(self):

        with self.assertRaises(ScopeError):
            self.request("/app/%2e%2e/admin")

    def test_unapproved_method(self):

        with self.assertRaises(ScopeError):
            self.request(method="POST")

    def test_expired_authorization(self):

        self.now = datetime(
            2030, 1, 1, 14, 0,
            tzinfo=timezone.utc
        )

        with self.assertRaises(ScopeError):
            self.request()

    def test_request_budget(self):

        self.request()
        self.tick += 2
        self.request()
        self.tick += 2

        with self.assertRaises(ScopeError):
            self.request()

    def test_rate_limit(self):

        self.request()

        with self.assertRaises(ScopeError):
            self.request()

    def test_emergency_stop(self):

        self.gate.stop()

        with self.assertRaises(ScopeError):
            self.request()

    def test_rejected_request_not_counted(self):

        with self.assertRaises(ScopeError):
            self.request("/excluded")

        self.assertEqual(self.gate.used, 0)

    def test_query_rejected(self):

        with self.assertRaises(ScopeError):
            self.request("/app?token=synthetic")

    def test_credentials_in_url_rejected(self):

        with self.assertRaises(ScopeError):
            self.gate.reserve(
                "GET",
                "https://user:password@example.invalid/app"
            )


if __name__ == "__main__":
    unittest.main()
