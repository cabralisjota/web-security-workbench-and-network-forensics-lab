import json
import secrets

from pathlib import Path
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from urllib.request import (
    Request, HTTPSHandler,
    ProxyHandler, build_opener
)
from urllib.error import HTTPError

from tls_support import local_https


PASSWORD = secrets.token_urlsafe(20)
SESSIONS = {}
CLOCK = 1000
TTL = 60


class SessionLab(BaseHTTPRequestHandler):

    def reply(self, status, body, token=None):

        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header(
            "Content-Length", str(len(payload))
        )
        self.send_header(
            "Content-Type", "application/json"
        )

        if token:
            cookie = f"session={token}; Path=/"

            if self.fixed:
                cookie += "; Secure; HttpOnly; SameSite=Strict"

            self.send_header("Set-Cookie", cookie)

        self.end_headers()
        self.wfile.write(payload)

    def prepare(self):

        parts = self.path.strip("/").split("/")

        if len(parts) != 2:
            return False

        self.mode, self.action = parts

        if self.mode not in ("weak", "fixed"):
            return False

        self.fixed = self.mode == "fixed"

        cookie = SimpleCookie(
            self.headers.get("Cookie", "")
        )

        self.token = (
            cookie["session"].value
            if "session" in cookie else None
        )

        self.session = SESSIONS.get(
            (self.mode, self.token)
        )

        return True

    def issue(self, authenticated=False):

        token = secrets.token_urlsafe(32)

        SESSIONS[(self.mode, token)] = {
            "authenticated": authenticated,
            "expires": CLOCK + TTL
        }

        return token

    def active(self):

        if not self.session:
            return False

        if self.fixed and CLOCK >= self.session["expires"]:
            return False

        return self.session["authenticated"]

    def do_GET(self):

        if not self.prepare():
            return self.reply(404, {"error": "not found"})

        if self.action == "session":
            return self.reply(
                200, {"status": "anonymous"},
                self.issue()
            )

        if self.action == "private":

            if not self.active():
                return self.reply(
                    401, {"error": "unauthenticated"}
                )

            return self.reply(
                200, {"status": "authenticated"}
            )

        self.reply(404, {"error": "not found"})

    def do_POST(self):

        if not self.prepare():
            return self.reply(404, {"error": "not found"})

        if self.action == "login":

            size = int(self.headers.get(
                "Content-Length", 0
            ))

            if not 1 <= size <= 1024:
                return self.reply(400, {"error": "invalid body"})

            try:
                body = json.loads(self.rfile.read(size))
                password = body.get("password", "")
            except (ValueError, AttributeError):
                return self.reply(400, {"error": "invalid body"})

            if (
                not isinstance(password, str)
                or not secrets.compare_digest(password, PASSWORD)
            ):
                return self.reply(
                    401, {"error": "invalid credentials"}
                )

            if self.fixed:
                SESSIONS.pop((self.mode, self.token), None)
                token = self.issue(True)

            elif self.session:
                token = self.token
                self.session["authenticated"] = True

            else:
                token = self.issue(True)

            return self.reply(
                200, {"status": "authenticated"}, token
            )

        if self.action == "logout":

            size = int(self.headers.get("Content-Length", 0))

            if not 0 <= size <= 1024:
                return self.reply(400, {"error": "invalid body"})

            self.rfile.read(size)

            if not self.active():
                return self.reply(
                    401, {"error": "unauthenticated"}
                )

            if self.fixed:
                SESSIONS.pop((self.mode, self.token), None)

            return self.reply(
                200, {"status": "logged out"}
            )

        self.reply(404, {"error": "not found"})

    def log_message(self, *args):
        pass


def request(opener, base, mode, action,
            token=None, data=None):

    headers = {}

    if token:
        headers["Cookie"] = f"session={token}"

    if data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()

    req = Request(
        f"{base}/{mode}/{action}",
        headers=headers,
        data=data
    )

    try:
        response = opener.open(req, timeout=5)
    except HTTPError as exc:
        response = exc

    with response:

        cookie = SimpleCookie(
            response.headers.get("Set-Cookie", "")
        )

        session = cookie.get("session")

        return {
            "status": response.code,
            "body": json.loads(response.read()),
            "token": session.value if session else None,
            "flags": bool(
                session
                and session["secure"]
                and session["httponly"]
                and session["samesite"].lower() == "strict"
            )
        }


observed = {}

with local_https(SessionLab) as (base, context):

    opener = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context)
    )

    for mode in ("weak", "fixed"):

        def call(action, token=None, data=None):
            return request(
                opener, base, mode, action, token, data
            )

        a = call("session")
        b = call("session")

        before = call("private", a["token"])

        invalid = call(
            "login", a["token"],
            {"password": "incorrect"}
        )

        login = call(
            "login", a["token"],
            {"password": PASSWORD}
        )

        token = login["token"]

        legitimate = call("private", token)
        previous = call("private", a["token"])

        logout = call("logout", token, {})
        revoked = call("private", token)

        fresh = call(
            "login", data={"password": PASSWORD}
        )

        CLOCK += TTL + 1

        expired = call("private", fresh["token"])

        unknown = call("private", "unknown")

        observed[mode] = {
            "Distinct session tokens":
                a["token"] != b["token"],

            "Anonymous private access":
                before["status"],

            "Invalid credentials rejected":
                invalid["status"] == 401
                and invalid["token"] is None,

            "Valid login":
                login["status"],

            "Authenticated private access":
                legitimate["status"],

            "Secure cookie attributes":
                login["flags"],

            "Session rotated after login":
                a["token"] != token,

            "Previous session access":
                previous["status"],

            "Logout response":
                logout["status"],

            "Post-logout session access":
                revoked["status"],

            "Expired session access":
                expired["status"],

            "Unknown token rejected":
                unknown["status"]
        }


EXPECTED = {
    "Distinct session tokens": (True, True),
    "Anonymous private access": (401, 401),
    "Invalid credentials rejected": (True, True),
    "Valid login": (200, 200),
    "Authenticated private access": (200, 200),
    "Secure cookie attributes": (False, True),
    "Session rotated after login": (False, True),
    "Previous session access": (200, 401),
    "Logout response": (200, 200),
    "Post-logout session access": (200, 401),
    "Expired session access": (200, 401),
    "Unknown token rejected": (401, 401)
}


print("\n===== SESSION SECURITY VALIDATION =====")

results = []

for name, expected in EXPECTED.items():

    actual = (
        observed["weak"][name],
        observed["fixed"][name]
    )

    passed = actual == expected

    results.append({
        "test": name,
        "expected": expected,
        "observed": actual,
        "passed": passed
    })

    print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(f"  Weak: {actual[0]} | Fixed: {actual[1]}")


passed = sum(r["passed"] for r in results)

print(f"\nPaired tests passed: {passed}/{len(results)}")

output = Path("reports/finance-sessions.json")
output.parent.mkdir(exist_ok=True)

output.write_text(json.dumps({
    "synthetic_lab": True,
    "transport": "Verified localhost HTTPS",
    "simulated_expiration_clock": True,
    "tests_passed": passed,
    "tests_total": len(results),
    "results": results
}, indent=2))

print("Evidence saved:", output)

if passed != len(results):
    raise SystemExit(1)
