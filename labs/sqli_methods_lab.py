import sqlite3
import time
from contextlib import closing

from core.sqli.model import InjectionPoint
from core.sqli.policy import ActiveSQLPolicy
from labs.sqli_lab import PROFILES


# Fixed, local-only training inputs.
PROBES = {
    "baseline": "alice",
    "error": "alice'",
    "true": "alice' AND 1=1 -- ",
    "false": "alice' AND 1=0 -- ",
    "delay_control": "alice' AND pause_ms(0)=0 -- ",
    "delay_low": "alice' AND pause_ms(30)=0 -- ",
    "delay_high": "alice' AND pause_ms(70)=0 -- "
}


def pause_ms(value):

    # Strictly bounded training-only database function.
    if type(value) is not int or not 0 <= value <= 70:
        raise ValueError("Delay outside lab limit")

    time.sleep(value / 1000.0)

    return 0


class ControlledLab:

    def __init__(self, profile, document):

        if profile not in PROFILES:
            raise ValueError("Unknown lab profile")

        self.profile = profile
        self.policy = ActiveSQLPolicy(document)

        self.point = InjectionPoint(
            "/api/users", "GET", "query", "name"
        )

        self.policy.approve_candidate(self.point)

        self.limit = min(
            self.policy.gate.max_requests, 30
        )

        self.used = 0

    def observe(self, probe):

        self.policy.approve_candidate(self.point)

        if probe not in PROBES:
            raise ValueError("Unknown fixed lab probe")

        if self.used >= self.limit:
            raise ValueError("Local trial budget exhausted")

        trial = self.used
        self.used += 1

        started = time.perf_counter()

        value = PROBES[probe]

        status = 200

        with closing(sqlite3.connect(":memory:")) as db:

            db.execute(
                "CREATE TABLE users (username TEXT)"
            )

            db.execute(
                "INSERT INTO users VALUES (?)",
                ("alice",)
            )

            db.commit()

            # The test database permits reads only
            # after the fictional fixture is created.
            db.execute("PRAGMA query_only = ON")

            db.create_function(
                "pause_ms", 1, pause_ms
            )

            try:

                if PROFILES[self.profile]["vulnerable"]:

                    query = (
                        "SELECT COUNT(*) FROM users "
                        "WHERE username = '" + value + "'"
                    )

                    count = db.execute(query).fetchone()[0]

                else:

                    count = db.execute(
                        "SELECT COUNT(*) FROM users "
                        "WHERE username = ?",
                        (value,)
                    ).fetchone()[0]

                body = {"count": count}

            except sqlite3.Error as exc:

                status = 400

                body = {
                    "error": (
                        "sqlite3."
                        + type(exc).__name__
                        + ": "
                        + str(exc)
                    )
                }

        # Safe confounders independent of SQL execution.

        if self.profile == "rotating":
            body["nonce"] = f"rotation-{trial}"

        elif self.profile == "variant":
            body["variant"] = trial % 2

        elif self.profile == "slow":
            time.sleep(0.05)

        elif self.profile == "jitter":
            time.sleep(0.005 * (trial % 4))

        elif (
            self.profile == "rate_limited"
            and trial % 3 == 2
        ):
            status = 429
            body = {"error": "Synthetic rate limit"}

        return {
            "status": status,
            "body": body,
            "elapsed": time.perf_counter() - started
        }
