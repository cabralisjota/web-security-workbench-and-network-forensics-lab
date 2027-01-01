import json
import hashlib

from pathlib import Path
from datetime import datetime, timezone
from html import escape
from core.sql_error_indicator import detect

SAMPLES = {
    "mysql": [
        "You have an error in your SQL syntax",
        "Check your MySQL server version for the right syntax"
    ],
    "postgresql": [
        'ERROR: syntax error at or near "SELECT"',
        "psycopg2.errors.SyntaxError"
    ],
    "sqlite": [
        "sqlite3.OperationalError: syntax error",
        "SQLite3::SQLException"
    ],
    "mssql": [
        "Microsoft OLE DB Provider for SQL Server error",
        "Microsoft SQL Server: Incorrect syntax near"
    ],
    "oracle": [
        "ORA-00933: SQL command not properly ended",
        "ORA-00936: missing expression"
    ]
}


def fixture(message, positive):

    s = escape(message)

    if positive:
        return [
            ("text/html", 500, f"<p>{s}</p>"),
            ("text/html", 200,
             f"<h1>Application error</h1><p>{s}</p>"),
            ("application/json", 200,
             json.dumps({"error": message})),
            ("application/json", 500,
             json.dumps({"detail": {"message": message}})),
            ("text/plain", 500, message),
            ("text/plain", 200, "Database error: " + message),
            ("application/xml", 500,
             f"<error><message>{s}</message></error>"),
            ("application/soap+xml", 200,
             f"<Fault><faultstring>{s}</faultstring></Fault>"),
            ("application/xhtml+xml", 500,
             f"<html><body>{s}</body></html>"),
            ("application/json", 400,
             json.dumps({"errors": [{"message": message}]}))
        ]

    return [
        ("text/html", 200,
         f"<h1>Documentation</h1><code>{s}</code>"),
        ("text/html", 200,
         f"<title>SQL Tutorial</title><pre>{s}</pre>"),
        ("application/json", 200,
         json.dumps({"example": {"error": message}})),
        ("text/plain", 200,
         "Error reference: " + message),
        ("application/xml", 200,
         f"<documentation><message>{s}</message></documentation>"),
        ("text/html", 200,
         f"<script>const example='{s}';</script>"),
        ("application/json", 200,
         json.dumps({"sql_error": None, "status": "ok"})),
        ("text/plain", 500, "Something went wrong"),
        ("text/html", 200, "<nav>SQL and database help</nav>"),
        ("application/json", 400,
         json.dumps({"error": "Invalid input"}))
    ]


def main():
    records = []
    classes = {}

    print("===== SQL ERROR DEVELOPMENT BENCHMARK =====")

    for family, samples in SAMPLES.items():

        tp = tn = fp = fn = state_errors = 0

        for sample in samples:
            for positive in (True, False):

                for mime, status, content in fixture(
                    sample, positive
                ):

                    actual = detect(
                        content.encode(), mime, status
                    )

                    hit = actual["state"] == "INDICATOR"
                    correct = actual["families"] == [family]

                    expected = (
                        "INDICATOR" if positive else "NO_FINDING"
                    )

                    if actual["state"] != expected:
                        state_errors += 1

                    if positive:
                        if hit and correct:
                            tp += 1
                        else:
                            fn += 1
                    elif hit:
                        fp += 1
                    else:
                        tn += 1

                    records.append({
                        "family": family,
                        "expected_state": expected,
                        "actual": actual,
                        "positive": positive,
                        "mime": mime,
                        "status": status
                    })

        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        fpr = fp / (fp + tn) if fp + tn else 0

        classes[family] = {
            "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": precision,
            "recall": recall,
            "fpr": fpr,
            "state_errors": state_errors,
            "applicable_cases": tp + tn + fp + fn
        }

        print(family, classes[family])


    manual_tests = [
        detect(b"example", "application/octet-stream"),
        detect(b'{"error":', "application/json"),
        detect(b"x" * 32769, "text/plain"),
        detect(b"example", "text/plain", complete=False),
        detect(b"<!DOCTYPE root><root/>", "application/xml"),
        detect(b"<p>ORA-00933</p>", "text/html")
    ]

    manual_passed = sum(
        x["state"] == "NEEDS_MANUAL"
        for x in manual_tests
    )

    unsupported_confirmations = sum(
        x["actual"]["vulnerability_confirmed"]
        for x in records
    )

    state_accuracy = sum(
        r["expected_state"] == r["actual"]["state"]
        for r in records
    ) / len(records)

    gate = (
        all(
            c["precision"] >= .95
            and c["recall"] >= .95
            and c["fpr"] <= .05
            for c in classes.values()
        )
        and state_accuracy >= .95
        and unsupported_confirmations == 0
        and manual_passed == len(manual_tests)
    )

    summary = {
        "phase": "6.4B.1",
        "cases": len(records),
        "classes": classes,
        "state_accuracy": state_accuracy,
        "manual_tests_passed": manual_passed,
        "unsupported_confirmations": unsupported_confirmations,
        "development_gate": gate,
        "independent_validation": "PENDING",
        "live_assessment_integration": "PENDING",
        "external_requests": 0,
        "detector_sha256": hashlib.sha256(
            Path("core/sql_error_indicator.py").read_bytes()
        ).hexdigest(),
        "records": records
    }

    folder = Path.home() / "workbench-private" / "benchmarks"
    folder.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = folder / f"SQL-ERROR-{stamp}.json"
    path.write_text(json.dumps(summary, indent=2))

    print("\n===== FINAL RESULTS =====")
    print("Cases:", len(records))
    print("State accuracy:", state_accuracy)
    print("Manual handling:", manual_passed, "/ 6")
    print("Unsupported confirmations:", unsupported_confirmations)
    print("Development gate:", gate)
    print("External requests: 0")
    print("Independent validation: PENDING")
    print("Live integration: PENDING")
    print("Report:", path)

    raise SystemExit(0 if gate else 1)


if __name__ == "__main__":
    main()
