from dataclasses import dataclass
import re

LOCATIONS = {
    "query", "form", "json",
    "header", "cookie", "path"
}

METHOD_RULES = {
    "error": {
        "initial_state": "INDICATOR",
        "confirmation_enabled": False
    },
    "boolean": {
        "initial_state": "INDICATOR",
        "confirmation_enabled": False
    },
    "timing": {
        "initial_state": "INDICATOR",
        "confirmation_enabled": False
    }
}

SENSITIVE = {
    "password", "passwd", "token", "session",
    "session_id", "api_key", "authorization",
    "csrf", "secret", "access_token", "refresh_token"
}


def valid_name(name):

    return (
        isinstance(name, str)
        and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_-]{0,63}",
            name
        ) is not None
        and name.lower() not in SENSITIVE
    )


@dataclass(frozen=True)
class InjectionPoint:

    path: str
    method: str
    location: str
    name: str

    def __post_init__(self):

        if self.location not in LOCATIONS:
            raise ValueError("Unsupported location")

        if self.method not in ("GET", "POST"):
            raise ValueError("Unsupported method")

        if not valid_name(self.name):
            raise ValueError("Invalid parameter name")
