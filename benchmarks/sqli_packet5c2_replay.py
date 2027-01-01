import json
import hashlib
import sys

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

WORK = ROOT / "validation/sqli_batch01"

OUTPUT = WORK / "predictions.json"

if OUTPUT.exists():
    raise SystemExit(
        "Predictions already exist. Preserve them "
        "before conducting another evaluation."
    )

def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


print("\nSQLI PACKET 5C-2")
print("OFFLINE DETECTOR EXECUTION")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

preflight = json.loads(
    (WORK / "replay_preflight.json").read_text()
)

if sha(canonical(freeze["files"])) != freeze["baseline_id"]:

    raise RuntimeError(
        "Baseline manifest integrity failure"
    )

for relative, metadata in freeze["files"].items():

    path = ROOT / relative

    if sha(path.read_bytes()) != metadata["sha256"]:

        raise RuntimeError(
            f"Frozen file changed: {relative}"
        )

print("Frozen files verified:", len(freeze["files"]))

observation_bytes = (
    WORK / "observations.json"
).read_bytes()

if sha(observation_bytes) != preflight["observations_sha256"]:

    raise RuntimeError(
        "Observation dataset changed"
    )

if preflight["baseline_id"] != freeze["baseline_id"]:

    raise RuntimeError(
        "Preflight baseline mismatch"
    )

cases = json.loads(observation_bytes)

if len(cases) != 60:

    raise RuntimeError("Unexpected case count")

network_attempts = []

def network_guard(event, args):

    blocked = {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.sendto",
        "socket.sendmsg",
    }

    if event in blocked:

        network_attempts.append(event)

        raise PermissionError(
            "Network disabled during replay"
        )

sys.addaudithook(network_guard)

from core.sql_error_indicator import detect

print("\nDETECTOR INTERFACE CHECK")

neutral = (
    "<html><body>Ordinary synthetic page"
    "</body></html>"
)

body_format = None

for candidate in ("text", "bytes"):

    body = (
        neutral.encode("utf-8")
        if candidate == "bytes"
        else neutral
    )

    try:

        probe = detect(
            body,
            "text/html",
            status=200,
            complete=True,
            content_encoding="identity",
        )

        state = probe.get("state")

        print(candidate, ":", state)

        if state == "NO_FINDING":

            body_format = candidate
            break

    except Exception as exc:

        print(candidate, ":", type(exc).__name__)

if body_format is None:

    raise RuntimeError(
        "Could not establish detector input format"
    )

print("Selected input format:", body_format)

results = []
exceptions = 0

for case in cases:

    for observation in case["observations"]:

        body = observation["body_excerpt"]

        if body_format == "bytes":

            body = body.encode("utf-8")

        headers = {
            str(key).lower(): str(value)
            for key, value
            in observation["headers"].items()
        }

        encoding = headers.get(
            "content-encoding",
            "identity"
        )

        for mode, complete in (
            ("strict", False),
            ("exploratory", True),
        ):

            try:

                result = detect(
                    body,
                    observation["mime"],
                    status=observation["status"],
                    complete=complete,
                    content_encoding=encoding,
                )

                row = {
                    "case_id": case["case_id"],
                    "observation": observation["kind"],
                    "mode": mode,
                    "state": result.get("state"),
                    "result": result,
                }

            except Exception as exc:

                exceptions += 1

                row = {
                    "case_id": case["case_id"],
                    "observation": observation["kind"],
                    "mode": mode,
                    "state": "EXCEPTION",
                    "error": type(exc).__name__,
                }

            results.append(row)

print("\nREPLAY RESULTS")

for mode in ("strict", "exploratory"):

    for observation in ("test", "control"):

        subset = [
            row for row in results
            if row["mode"] == mode
            and row["observation"] == observation
        ]

        states = Counter(
            row["state"] for row in subset
        )

        print(
            "\n",
            mode.upper(),
            observation.upper(),
        )

        for state, count in states.items():

            print(state, ":", count)


def serialize_extra(value):

    if isinstance(value, (set, frozenset)):

        return sorted(value)

    raise TypeError(
        "Unsupported result type"
    )


prediction_bytes = json.dumps(
    results,
    sort_keys=True,
    separators=(",", ":"),
    default=serialize_extra,
).encode()

report = {
    "packet": "5C-2",
    "baseline_id": freeze["baseline_id"],
    "dataset_sha256": preflight["dataset_sha256"],
    "observations_sha256": sha(observation_bytes),
    "prediction_sha256": sha(prediction_bytes),
    "dataset_status": (
        "SEMI_INDEPENDENT_SUPPLEMENTARY"
    ),
    "cases": len(cases),
    "replay_calls": len(results),
    "exceptions": exceptions,
    "network_attempts": len(network_attempts),
    "ground_truth_labels_loaded": False,
    "independently_validated": False,
    "results": results,
}

with OUTPUT.open("x") as handle:

    json.dump(
        report,
        handle,
        indent=2,
        default=serialize_extra,
    )

print("\nFINAL SUMMARY")
print("=" * 45)
print("Cases:", len(cases))
print("Replay calls:", len(results))
print("Exceptions:", exceptions)
print("Network attempts:", len(network_attempts))
print("Ground-truth labels loaded: NO")
print("Prediction SHA-256:", report["prediction_sha256"])
print("Predictions locked:", OUTPUT.relative_to(ROOT))
print("Independent validation: PENDING")

