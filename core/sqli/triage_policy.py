POLICY_VERSION = "1.0"

DISPOSITIONS = {
    "INDICATOR": "ANALYST_REVIEW",
    "NEEDS_MANUAL": "MANUAL_ASSESSMENT",
    "NO_FINDING": "NO_RECOGNIZED_INDICATOR",
}

DISPLAY_LABELS = {
    "ANALYST_REVIEW":
        "Suspicious evidence - analyst review required",

    "MANUAL_ASSESSMENT":
        "Insufficient evidence - manual assessment required",

    "NO_RECOGNIZED_INDICATOR":
        "No recognized indicator - not proof of safety",

    "INTEGRITY_REVIEW":
        "Unexpected detector state - integrity review required",
}


def triage(state, reason=None):

    disposition = DISPOSITIONS.get(
        state,
        "INTEGRITY_REVIEW"
    )

    return {
        "policy_version": POLICY_VERSION,

        "detector_state": state,

        "detector_reason":
            reason or "NOT_REPORTED",

        "disposition": disposition,

        "display_label":
            DISPLAY_LABELS[disposition],

        "requires_review":
            disposition != "NO_RECOGNIZED_INDICATOR",

        "detector_reported_confirmation":
            state == "CONFIRMED",

        "analyst_reviewed": False,

        "vulnerability_confirmed": None,

        "safety_established": None,
    }

