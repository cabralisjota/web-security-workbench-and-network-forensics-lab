from .application_evidence import assess_pair
from .triage_policy import triage

VERSION = "1.0"

def channel_findings(
    case_id,
    baseline,
    variation,
    *,
    cooperation_available=False,
    cooperative_observation_complete=False
):

    before = baseline["passive_state"]
    after = variation["passive_state"]

    allowed = {
        "NO_FINDING",
        "INDICATOR",
        "NEEDS_MANUAL"
    }

    if before not in allowed or after not in allowed:
        raise ValueError("Unexpected passive detector state")

    if before == "NO_FINDING" and after == "INDICATOR":
        passive_state = "INDICATOR"

    elif before != "NO_FINDING" or after == "NEEDS_MANUAL":
        passive_state = "NEEDS_MANUAL"

    else:
        passive_state = "NO_FINDING"

    passive = {
        **triage(
            passive_state,
            "paired_http_observation"
        ),
        "case_id": case_id,
        "evidence_channel": "passive_http",
        "execution_state": "COMPLETE",
        "coverage_state": "response_pair_observed",
        "cooperation_required": False
    }

    if cooperation_available is not True:

        application = {
            "case_id": case_id,
            "evidence_channel": "application_side",
            "execution_state": "NOT_RUN",
            "coverage_state": "channel_unavailable",
            "cooperation_required": True,
            "cooperation_available": False,
            "detector_state": None,
            "disposition": "CHANNEL_UNAVAILABLE",
            "display_label":
                "Application-side channel unavailable",
            "requires_review": False,
            "analyst_reviewed": False,
            "vulnerability_confirmed": None,
            "safety_established": None
        }

    elif cooperative_observation_complete is not True:

        application = {
            **triage(
                "NEEDS_MANUAL",
                "cooperative_observation_incomplete"
            ),
            "case_id": case_id,
            "evidence_channel": "application_side",
            "execution_state": "INCOMPLETE",
            "coverage_state": "observation_incomplete",
            "cooperation_required": True,
            "cooperation_available": True
        }

    else:

        finding = assess_pair(
            baseline,
            variation
        )

        reason = finding["reason"]

        categories = {
            event["category"]
            for event in variation["exceptions"]
        }

        if (
            reason == "unresolved_application_error"
            and categories == {"OTHER_OPERATIONAL_ERROR"}
        ):
            reason = "operational_error_non_syntax"

        if finding["reason"] == "baseline_not_clean":
            coverage = "baseline_not_clean"

        elif "SQL_SYNTAX_DIAGNOSTIC" in categories:
            coverage = "diagnostic_observed"

        elif categories or variation["status"] >= 500:
            coverage = "other_error_observed"

        else:
            coverage = "trigger_not_observed"

        application = {
            **triage(finding["state"], reason),
            "case_id": case_id,
            "evidence_channel": "application_side",
            "execution_state": "COMPLETE",
            "coverage_state": coverage,
            "cooperation_required": True,
            "cooperation_available": True
        }

    return {
        "passive_http": passive,
        "application_side": application
    }
