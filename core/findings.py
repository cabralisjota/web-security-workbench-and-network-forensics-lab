import re
import uuid

from enum import Enum
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone


class FindingState(str, Enum):

    OBSERVED = "OBSERVED"
    INDICATOR = "INDICATOR"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NEEDS_MANUAL = "NEEDS_MANUAL"


VALID_ROLES = {
    "observation",
    "test",
    "control",
    "review"
}

VALID_CLAIMS = {
    "configuration",
    "vulnerability",
    "suspicious_activity",
    "forensic_observation"
}

VALID_SEVERITIES = {
    None, "info", "low", "medium", "high", "critical"
}

VALID_CONFIDENCE = {
    None, "low", "medium", "high"
}


# Initial class-specific confirmation requirements.
# These are structural evidence requirements,
# not automatic vulnerability verification.

CONFIRMATION_RULES = {
    "missing_header": {
        "claim": "configuration",
        "roles": {"observation"}
    },
    "bola": {
        "claim": "vulnerability",
        "roles": {"test", "control"}
    },
    "bfla": {
        "claim": "vulnerability",
        "roles": {"test", "control"}
    },
    "expired_session": {
        "claim": "vulnerability",
        "roles": {"test", "control"}
    }
}


@dataclass(frozen=True)
class EvidenceRef:

    evidence_id: str
    sha256: str
    role: str

    def validate(self):

        if not self.evidence_id.strip():
            raise ValueError("Evidence ID required")

        if not re.fullmatch(r"[a-f0-9]{64}", self.sha256):
            raise ValueError("Invalid SHA-256 fingerprint")

        if self.role not in VALID_ROLES:
            raise ValueError("Invalid evidence role")


@dataclass(frozen=True)
class Finding:

    title: str
    source_module: str
    finding_class: str
    claim_type: str

    state: FindingState

    evidence: tuple[EvidenceRef, ...]

    severity: str | None = None
    confidence: str | None = None

    method: str = ""
    rationale: str = ""

    finding_id: str = field(
        default_factory=lambda: "WB-" + uuid.uuid4().hex
    )

    created_utc: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def validate(self):

        if not self.title.strip():
            raise ValueError("Title required")

        if not self.source_module.strip():
            raise ValueError("Source module required")

        if not self.finding_class.strip():
            raise ValueError("Finding class required")

        if not isinstance(self.state, FindingState):
            raise ValueError("Invalid finding state")

        if self.claim_type not in VALID_CLAIMS:
            raise ValueError("Invalid claim type")

        if self.severity not in VALID_SEVERITIES:
            raise ValueError("Invalid severity")

        if self.confidence not in VALID_CONFIDENCE:
            raise ValueError("Invalid confidence")

        if not self.evidence:
            raise ValueError("Evidence required")

        for item in self.evidence:
            item.validate()

        ids = [item.evidence_id for item in self.evidence]

        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate evidence ID")

        roles = {item.role for item in self.evidence}

        if self.state == FindingState.INDICATOR:
            if not self.method.strip():
                raise ValueError("Detection method required")

        if self.state == FindingState.CONFIRMED:

            rule = CONFIRMATION_RULES.get(
                self.finding_class
            )

            if rule is None:
                raise ValueError(
                    "No registered confirmation method"
                )

            if self.claim_type != rule["claim"]:
                raise ValueError(
                    "Claim incompatible with finding class"
                )

            if not rule["roles"].issubset(roles):
                raise ValueError(
                    "Required confirmation evidence missing"
                )

            if not self.method.strip():
                raise ValueError(
                    "Confirmation method required"
                )

            if not self.rationale.strip():
                raise ValueError(
                    "Confirmation rationale required"
                )

            if {"test", "control"}.issubset(roles):

                test_hashes = {
                    e.sha256 for e in self.evidence
                    if e.role == "test"
                }

                control_hashes = {
                    e.sha256 for e in self.evidence
                    if e.role == "control"
                }

                if test_hashes & control_hashes:
                    raise ValueError(
                        "Test and control evidence overlap"
                    )

        if self.state == FindingState.NEEDS_MANUAL:

            if not self.rationale.strip():
                raise ValueError(
                    "Manual review question required"
                )

        if self.state == FindingState.FALSE_POSITIVE:

            if "review" not in roles:
                raise ValueError(
                    "Review evidence required"
                )

            if not self.rationale.strip():
                raise ValueError(
                    "False-positive rationale required"
                )

        return True

    def to_dict(self):

        self.validate()

        result = asdict(self)
        result["state"] = self.state.value

        return result
