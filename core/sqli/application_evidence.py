import sqlite3

VERSION = "1.0"

def observe_exception(exception):

    category = "NON_DATABASE_EXCEPTION"

    if isinstance(exception, sqlite3.IntegrityError):
        category = "INTEGRITY_CONSTRAINT"

    elif isinstance(exception, sqlite3.OperationalError):
        message = str(exception).lower()

        if (
            "syntax error" in message
            or message.startswith("unrecognized token:")
            or message.strip() == "incomplete input"
        ):
            category = "SQL_SYNTAX_DIAGNOSTIC"
        else:
            category = "OTHER_OPERATIONAL_ERROR"

    elif isinstance(exception, sqlite3.Error):
        category = "OTHER_DATABASE_ERROR"

    return {
        "exception_type": type(exception).__name__,
        "category": category,
        "database_error": isinstance(
            exception, sqlite3.Error
        )
    }


def assess_pair(baseline, variation):

    def result(state, reason):
        return {
            "channel": "application_side",
            "version": VERSION,
            "state": state,
            "reason": reason,
            "vulnerability_confirmed": None,
            "safety_established": None
        }

    before = baseline["exceptions"]
    after = variation["exceptions"]

    if before or not 200 <= baseline["status"] < 300:
        return result(
            "NEEDS_MANUAL",
            "baseline_not_clean"
        )

    categories = {
        event["category"] for event in after
    }

    if categories == {"SQL_SYNTAX_DIAGNOSTIC"}:
        return result(
            "INDICATOR",
            "new_application_sql_syntax_diagnostic"
        )

    if "SQL_SYNTAX_DIAGNOSTIC" in categories:
        return result(
            "NEEDS_MANUAL",
            "mixed_application_errors"
        )

    if categories == {"INTEGRITY_CONSTRAINT"}:
        return result(
            "NO_FINDING",
            "integrity_constraint_only"
        )

    if after or variation["status"] >= 500:
        return result(
            "NEEDS_MANUAL",
            "unresolved_application_error"
        )

    return result(
        "NO_FINDING",
        "no_recognized_sql_diagnostic"
    )
