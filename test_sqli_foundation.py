import unittest

from core.scope import ScopeGate, ScopeError
from core.sqli.model import InjectionPoint
from core.sqli.discovery import (
    discover_url, discover_forms
)
from core.sqli.policy import ActiveSQLPolicy
from labs.sqli_lab import observe
from test_sql_error_integration import scope


BASE = "https://localhost:8443"


def document():

    doc = scope(BASE)

    doc["allow_sqli_active"] = True

    doc["sqli_points"] = [{
        "path": "/api/users",
        "method": "GET",
        "location": "query",
        "name": "name"
    }]

    return doc


def approved_point():

    return InjectionPoint(
        "/api/users", "GET", "query", "name"
    )


class FoundationTests(unittest.TestCase):

    def test_passive_url(self):

        gate = ScopeGate(document())

        points = discover_url(
            BASE + "/api/users?name=fictional&token=secret",
            gate
        )

        self.assertEqual(points, (approved_point(),))
        self.assertNotIn("fictional", repr(points))
        self.assertEqual(gate.used, 0)

    def test_passive_forms(self):

        html = b'''
        <form action="/api/users" method="GET">
          <input name="name" value="fictional">
          <input type="password" name="password">
        </form>
        <form action="https://example.invalid/">
          <input name="external">
        </form>
        <form action="/login" method="POST">
          <input name="username">
        </form>'''

        gate = ScopeGate(document())

        points = discover_forms(html, BASE, gate)

        self.assertEqual(len(points), 2)
        self.assertEqual(gate.used, 0)

    def test_existing_scope_preserved(self):

        gate = ScopeGate(document())

        with self.assertRaises(ScopeError):
            gate.reserve(
                "GET", BASE + "/api/users?name=alice"
            )

    def test_active_opt_in_required(self):

        doc = document()
        doc.pop("allow_sqli_active")

        with self.assertRaises(ScopeError):
            ActiveSQLPolicy(doc)

    def test_training_only(self):

        doc = document()
        doc["mode"] = "website_assessment"
        doc["origin"] = "https://example.invalid"

        with self.assertRaises(ScopeError):
            ActiveSQLPolicy(doc)

    def test_exact_parameter_approval(self):

        policy = ActiveSQLPolicy(document())

        self.assertTrue(
            policy.approve_candidate(approved_point())
        )

        self.assertEqual(policy.gate.used, 0)

    def test_unapproved_parameter(self):

        with self.assertRaises(ScopeError):
            ActiveSQLPolicy(document()).approve_candidate(
                InjectionPoint(
                    "/api/users", "GET", "query", "other"
                )
            )

    def test_post_not_enabled(self):

        with self.assertRaises(ScopeError):
            ActiveSQLPolicy(document()).approve_candidate(
                InjectionPoint(
                    "/api/users", "POST", "form", "name"
                )
            )

    def test_legacy_lab_benign_control(self):

        for profile in ("vulnerable", "remediated"):

            result = observe(profile, "alice")

            self.assertEqual(result["status"], 200)
            self.assertEqual(
                result["body"]["users"], ["alice"]
            )

    def test_rotating_safe_target(self):

        a = observe("rotating", "alice", 0)
        b = observe("rotating", "alice", 1)

        self.assertNotEqual(a["body"], b["body"])
        self.assertEqual(
            a["body"]["users"], b["body"]["users"]
        )

    def test_variant_safe_target(self):

        a = observe("variant", "alice", 0)
        b = observe("variant", "alice", 1)

        self.assertNotEqual(a["body"], b["body"])

    def test_legitimate_delay(self):

        result = observe("slow", "alice")

        self.assertGreaterEqual(
            result["elapsed_seconds"], 0.05
        )

        self.assertEqual(result["status"], 200)

    def test_rate_limit_simulation(self):

        result = observe("rate_limited", "alice", 2)

        self.assertEqual(result["status"], 429)


if __name__ == "__main__":
    unittest.main()
