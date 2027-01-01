import time
import threading

import web_pentest

LOCK = threading.Lock()

PROFILES = {
    "vulnerable": {
        "mode": "vulnerable",
        "vulnerable": True
    },
    "remediated": {
        "mode": "fixed",
        "vulnerable": False
    },
    "rotating": {
        "mode": "fixed",
        "vulnerable": False
    },
    "variant": {
        "mode": "fixed",
        "vulnerable": False
    },
    "slow": {
        "mode": "fixed",
        "vulnerable": False
    },
    "jitter": {
        "mode": "fixed",
        "vulnerable": False
    },
    "rate_limited": {
        "mode": "fixed",
        "vulnerable": False
    }
}


def observe(profile, value, trial=0):

    config = PROFILES[profile]

    # Reuse the existing local SQLite training app.
    # Flask test client performs no network requests.

    started = time.monotonic()

    with LOCK:

        previous = web_pentest.MODE

        try:
            web_pentest.MODE = config["mode"]

            with web_pentest.app.test_client() as client:

                response = client.get(
                    "/api/users",
                    query_string={"name": value}
                )

                data = response.get_json()
                status = response.status_code

        finally:
            web_pentest.MODE = previous

    # Safe confounders unrelated to SQL injection.

    if not isinstance(data, dict):
        data = {"response": "unavailable"}

    if profile == "rotating":
        data["response_nonce"] = f"rotation-{trial}"

    if profile == "variant":
        data["page_variant"] = trial % 2

    if profile == "slow":
        time.sleep(0.05)

    if profile == "jitter":
        time.sleep(0.01 * (trial % 4))

    if profile == "rate_limited" and trial % 3 == 2:
        status = 429
        data = {"error": "Synthetic rate limit"}

    return {
        "status": status,
        "body": data,
        "elapsed_seconds": time.monotonic() - started
    }
