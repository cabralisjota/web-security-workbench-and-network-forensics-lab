import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from labs.sqli_lab import PROFILES
from labs.sqli_methods_lab import ControlledLab
from core.sqli.engine import assess_lab, METHODS
from test_sql_error_integration import scope


def document():

    doc = scope("https://localhost:8443")

    doc["max_requests"] = 30
    doc["allow_sqli_active"] = True

    doc["sqli_points"] = [{
        "path": "/api/users",
        "method": "GET",
        "location": "query",
        "name": "name"
    }]

    return doc


rows = []
metrics = {}

print("===== SQLI METHOD DEVELOPMENT BENCHMARK =====")

for method in METHODS:

    for profile, config in PROFILES.items():

        lab = ControlledLab(
            profile, document()
        )

        found = assess_lab(lab, method)

        if config["vulnerable"]:
            expected = "INDICATOR"

        elif (
            profile == "rate_limited"
            and method in ("boolean", "timing")
        ):
            expected = "NEEDS_MANUAL"

        else:
            expected = "NO_FINDING"

        row = {
            "method": method,
            "profile": profile,
            "vulnerable": config["vulnerable"],
            "expected_state": expected,
            "actual_state": found["state"],
            "local_trials": lab.used,
            "external_requests": lab.policy.gate.used,
            "result": found
        }

        rows.append(row)

        print(
            method, profile,
            "expected:", expected,
            "actual:", found["state"],
            flush=True
        )


for method in METHODS:

    group = [
        r for r in rows if r["method"] == method
    ]

    tp = sum(
        r["vulnerable"]
        and r["actual_state"] == "INDICATOR"
        for r in group
    )

    fp = sum(
        not r["vulnerable"]
        and r["actual_state"] == "INDICATOR"
        for r in group
    )

    fn = sum(
        r["vulnerable"]
        and r["actual_state"] != "INDICATOR"
        for r in group
    )

    tn = sum(
        not r["vulnerable"]
        and r["actual_state"] == "NO_FINDING"
        for r in group
    )

    manual = sum(
        r["actual_state"] == "NEEDS_MANUAL"
        for r in group
    )

    applicable = [
        r for r in group
        if r["expected_state"] != "NEEDS_MANUAL"
    ]

    accuracy = sum(
        r["actual_state"] == r["expected_state"]
        for r in group
    ) / len(group)

    coverage = sum(
        r["actual_state"] != "NEEDS_MANUAL"
        for r in applicable
    ) / len(applicable)

    metrics[method] = {
        "cases": len(group),
        "tp": tp, "tn": tn,
        "fp": fp, "fn": fn,
        "manual": manual,
        "precision": tp / (tp + fp) if tp + fp else 0,
        "recall": tp / (tp + fn) if tp + fn else 0,
        "fpr": fp / sum(
            not r["vulnerable"] for r in group
        ),
        "state_accuracy": accuracy,
        "applicable_coverage": coverage
    }

    print(method, metrics[method])


correct = sum(
    r["expected_state"] == r["actual_state"]
    for r in rows
)

confirmations = sum(
    r["result"]["vulnerability_confirmed"]
    for r in rows
)

external = sum(r["external_requests"] for r in rows)

gate = (
    correct == len(rows)
    and confirmations == 0
    and external == 0
)

summary = {
    "phase": "6.5B",
    "cases": len(rows),
    "correct_states": correct,
    "metrics": metrics,
    "local_trials": sum(r["local_trials"] for r in rows),
    "external_requests": external,
    "unsupported_confirmations": confirmations,
    "development_gate": gate,
    "independent_validation": "PENDING",
    "network_validation": "PENDING",
    "portfolio_certified": False,
    "engine_sha256": hashlib.sha256(
        Path("core/sqli/engine.py").read_bytes()
    ).hexdigest(),
    "results": rows
}

folder = Path.home() / "workbench-private" / "benchmarks"
folder.mkdir(parents=True, exist_ok=True)

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%SZ"
)

path = folder / f"SQLI-METHODS-{stamp}.json"

path.write_text(json.dumps(summary, indent=2))

print("\n===== FINAL SQLI METHOD RESULTS =====")
print("Correct states:", correct, "/", len(rows))
print("Local trials:", summary["local_trials"])
print("External requests:", external)
print("Unsupported confirmations:", confirmations)
print("Development gate:", gate)
print("Independent validation: PENDING")
print("Network validation: PENDING")
print("Report:", path)

raise SystemExit(0 if gate else 1)
