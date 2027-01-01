from dataclasses import asdict

from core.scope import ScopeGate, ScopeError, within


class ActiveSQLPolicy:

    """Candidate approval only. No HTTP dispatch."""

    def __init__(self, document):

        self.gate = ScopeGate(document)

        if self.gate.mode != "training":
            raise ScopeError(
                "Active SQLi restricted to training"
            )

        if document.get("allow_sqli_active") is not True:
            raise ScopeError(
                "Explicit active SQLi authorization required"
            )

        points = document.get("sqli_points")

        if not isinstance(points, list) or not points:
            raise ScopeError(
                "Explicit parameter allowlist required"
            )

        self.points = points

    def approve_candidate(self, point):

        gate = self.gate

        if gate.stopped:
            raise ScopeError("Assessment stopped")

        if not gate.start <= gate.now() < gate.end:
            raise ScopeError("Authorization expired")

        if point.method != "GET":
            raise ScopeError("Only query discovery supported")

        if point.location != "query":
            raise ScopeError("Location not enabled")

        if point.method not in gate.methods:
            raise ScopeError("Method denied")

        if not any(
            within(point.path, p)
            for p in gate.allowed_paths
        ):
            raise ScopeError("Path denied")

        if any(
            within(point.path, p)
            for p in gate.excluded_paths
        ):
            raise ScopeError("Excluded path")

        if asdict(point) not in self.points:
            raise ScopeError("Parameter not authorized")

        return True
