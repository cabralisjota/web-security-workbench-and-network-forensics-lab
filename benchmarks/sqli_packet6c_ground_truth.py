import json
import hashlib
import sqlite3
import sys

from html import escape
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

WORK = ROOT / "validation/sqli_controlled_6c"

def sha(data):

    return hashlib.sha256(data).hexdigest()


def canonical(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def save(name, data):

    path = WORK / name

    with path.open("x") as handle:

        json.dump(
            data,
            handle,
            indent=2
        )


if (WORK / "manifest.json").exists():

    raise SystemExit(
        "Controlled dataset already exists. "
        "Preserve the original experiment."
    )

WORK.mkdir(
    parents=True,
    exist_ok=True
)

print("\nSQLI PACKET 6C")
print("CONTROLLED DATABASE EVIDENCE")
print("=" * 45)

freeze = json.loads(
    (ROOT / "sqli_packet5a_freeze_v2.json")
    .read_text()
)

if sha(canonical(freeze["files"])) != freeze["baseline_id"]:

    raise RuntimeError("Invalid baseline manifest")

for relative, metadata in freeze["files"].items():

    path = ROOT / relative

    if sha(path.read_bytes()) != metadata["sha256"]:

        raise RuntimeError(
            f"Frozen source changed: {relative}"
        )

print("Frozen detector verified")

network_attempts = []

def network_guard(event, args):

    if event in {
        "socket.__new__",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.sendto",
        "subprocess.Popen",
        "os.system",
    }:

        network_attempts.append(event)

        raise PermissionError(
            "External operations disabled"
        )

sys.addaudithook(network_guard)

db = sqlite3.connect(":memory:")

db.execute("""
CREATE TABLE demo (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    score INTEGER CHECK(score >= 0)
)
""")

db.execute("""
INSERT INTO demo VALUES (1, 'alpha', 1)
""")

db.commit()

operations = {
    "missing_table":
        "SELECT id FROM absent_table",

    "missing_column":
        "SELECT absent_column FROM demo",

    "duplicate_primary":
        "INSERT INTO demo VALUES (1, 'beta', 1)",

    "duplicate_unique":
        "INSERT INTO demo VALUES (2, 'alpha', 1)",

    "not_null_constraint":
        "INSERT INTO demo VALUES (2, NULL, 1)",

    "check_constraint":
        "INSERT INTO demo VALUES (2, 'beta', -1)",
}

diagnostics = {}

print("\nACTUAL SQLITE EXCEPTIONS")

for mechanism, query in operations.items():

    try:

        db.execute(query)

    except sqlite3.Error as exc:

        diagnostics[mechanism] = {
            "exception": type(exc).__name__,
            "message": str(exc),
            "sqlite_errorname": getattr(
                exc,
                "sqlite_errorname",
                None
            ),
        }

        print(
            mechanism,
            ":",
            type(exc).__name__,
            "|",
            str(exc)
        )

    else:

        raise RuntimeError(
            f"Expected exception missing: {mechanism}"
        )

    finally:

        db.rollback()

db.close()


def render(mime, category, message):

    if category == "genuine":
        title = "Database operation failed"
        content = message

    elif category == "documentation":
        title = "Database documentation example"
        content = message

    else:
        title = "Application response"
        content = "The requested operation completed."

    if mime == "application/json":

        if category == "genuine":

            value = {
                "error": {
                    "message": content,
                    "component": "sqlite3",
                }
            }

        elif category == "documentation":

            value = {
                "article": {
                    "title": title,
                    "example": content,
                }
            }

        else:

            value = {
                "message": content
            }

        return json.dumps(value)

    if mime == "text/html":

        if category == "documentation":

            return (
                "<html><body><article>"
                f"<h1>{escape(title)}</h1>"
                f"<code>{escape(content)}</code>"
                "</article></body></html>"
            )

        return (
            "<html><body><main>"
            f"<h1>{escape(title)}</h1>"
            f"<p>{escape(content)}</p>"
            "</main></body></html>"
        )

    return title + "\n" + content


observations = []
labels = []

formats = [
    "application/json",
    "text/html",
    "text/plain",
]

for mechanism, diagnostic in diagnostics.items():

    message = (
        "sqlite3."
        + diagnostic["exception"]
        + ": "
        + diagnostic["message"]
    )

    for mime in formats:

        for category in (
            "genuine",
            "documentation",
            "benign",
        ):

            case_id = sha(
                f"{mechanism}|{mime}|{category}"
                .encode()
            )[:16]

            body = render(
                mime,
                category,
                message
            )

            status = (
                500 if category == "genuine"
                else 200
            )

            observations.append({
                "case_id": case_id,
                "mime": mime,
                "status": status,
                "body": body,
                "complete": True,
            })

            labels.append({
                "case_id": case_id,
                "mechanism": mechanism,
                "category": category,
                "live_database_diagnostic":
                    category == "genuine",
                "sql_injection_ground_truth": None,
            })

manifest = {
    "packet": "6C",
    "baseline_id": freeze["baseline_id"],
    "case_count": len(observations),
    "error_source_count": len(diagnostics),
    "observation_sha256": sha(
        canonical(observations)
    ),
    "label_sha256": sha(
        canonical(labels)
    ),
    "ground_truth_type":
        "CONTROLLED_DIAGNOSTIC_ORIGIN",
    "independently_validated": False,
}

save("observations.json", observations)
save("labels.json", labels)
save("manifest.json", manifest)

print("\nDataset constructed and locked")
print("Cases:", len(observations))

from core.sql_error_indicator import detect

predictions = []

for case in observations:

    result = detect(
        case["body"].encode("utf-8"),
        case["mime"],
        status=case["status"],
        complete=True,
        content_encoding="identity",
    )

    predictions.append({
        "case_id": case["case_id"],
        "state": result.get("state"),
        "reason": result.get("reason"),
    })

save("predictions.json", predictions)

label_map = {
    row["case_id"]: row
    for row in labels
}

case_map = {
    row["case_id"]: row
    for row in observations
}

counts = {}

for prediction in predictions:

    cid = prediction["case_id"]

    label = label_map[cid]
    case = case_map[cid]

    group = (
        label["category"],
        case["mime"],
    )

    counts.setdefault(group, Counter())[
        prediction["state"]
    ] += 1

print("\nRESULTS BY CATEGORY AND FORMAT")

for (category, mime), states in sorted(counts.items()):

    print("\n", category.upper(), mime)
    print(dict(states))

genuine = [
    row for row in predictions
    if label_map[row["case_id"]]["live_database_diagnostic"]
]

recognized = sum(
    row["state"] == "INDICATOR"
    for row in genuine
)

manual = sum(
    row["state"] == "NEEDS_MANUAL"
    for row in genuine
)

report = {
    "packet": "6C",
    "cases": len(observations),
    "actual_sqlite_exception_types": len(diagnostics),
    "genuine_diagnostics": len(genuine),
    "genuine_indicators": recognized,
    "genuine_abstentions": manual,
    "diagnostic_recognition_rate": round(
        recognized / len(genuine),
        4
    ),
    "groups": {
        f"{category}:{mime}": dict(states)
        for (category, mime), states
        in counts.items()
    },
    "network_attempts": len(network_attempts),
    "sql_injection_accuracy_established": False,
    "independently_validated": False,
}

save("controlled_results.json", report)

print("\nFINAL SUMMARY")
print("=" * 45)
print(json.dumps(report, indent=2))
print("\nResults:", WORK.relative_to(ROOT))

