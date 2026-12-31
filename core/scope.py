import json
import math
import re
import threading
import time

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


class ScopeError(ValueError):
    pass


def utc_now():
    return datetime.now(timezone.utc)


def parse_time(value):

    try:
        result = datetime.fromisoformat(value)
    except (ValueError, TypeError) as exc:
        raise ScopeError(
            "Invalid authorization timestamp"
        ) from exc

    if result.tzinfo is None:
        raise ScopeError("Timestamp requires timezone")

    return result.astimezone(timezone.utc)


def safe_path(path):

    if not isinstance(path, str):
        raise ScopeError("Invalid path")

    if not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path):
        raise ScopeError("Ambiguous path rejected")

    if "//" in path:
        raise ScopeError("Repeated path separators rejected")

    if any(
        part in (".", "..")
        for part in path.split("/")
    ):
        raise ScopeError("Path traversal rejected")

    return path


def within(path, prefix):

    return (
        prefix == "/"
        or path == prefix.rstrip("/")
        or path.startswith(prefix.rstrip("/") + "/")
    )


def parse_url(url):

    if (
        not isinstance(url, str)
        or not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
        or "\\" in url
        or "%" in url
        or "#" in url
        or "?" in url
    ):
        raise ScopeError("Ambiguous URL rejected")

    try:
        p = urlsplit(url)
        port = p.port if p.port is not None else 443
    except ValueError as exc:
        raise ScopeError("Invalid URL") from exc

    if p.scheme != "https":
        raise ScopeError("HTTPS required")

    if p.username or p.password or not p.hostname:
        raise ScopeError("Invalid URL authority")

    if not 1 <= port <= 65535:
        raise ScopeError("Invalid port")

    host = p.hostname.lower()

    if host != 'localhost' and not re.fullmatch(
        r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",
        host
    ):
        raise ScopeError("Invalid approved hostname")

    if not re.search(r"[a-z]", host.split(".")[-1]):
        raise ScopeError("IP literals not permitted")

    if any(
        label.startswith("-") or label.endswith("-")
        for label in host.split(".")
    ):
        raise ScopeError("Invalid hostname label")

    return (
        p.scheme,
        host,
        port,
        safe_path(p.path or "/")
    )


class ScopeGate:

    def __init__(self, document,
                 now=utc_now,
                 monotonic=time.monotonic):

        self.now = now
        self.monotonic = monotonic

        for key in (
            "assessment_id",
            "authorized_by",
            "authorization_reference"
        ):

            value = document.get(key)

            if not isinstance(value, str) or not value.strip():
                raise ScopeError(
                    f"Required authorization field: {key}"
                )

        self.assessment_id = document["assessment_id"]

        origin = parse_url(document["origin"])

        if origin[3] != "/":
            raise ScopeError("Origin cannot contain a path")

        self.mode = document.get(
            "mode", "website_assessment"
        )

        if self.mode not in ("training", "website_assessment"):
            raise ScopeError("Unsupported assessment mode")

        if self.mode == "training" and origin[1] != "localhost":
            raise ScopeError("Training requires localhost")

        if self.mode == "website_assessment" and origin[1] == "localhost":
            raise ScopeError("Localhost requires training mode")

        self.origin = origin[:3]

        self.start = parse_time(document["start_utc"])
        self.end = parse_time(document["end_utc"])

        if self.start >= self.end:
            raise ScopeError("Invalid assessment window")

        self.allowed_paths = tuple(
            safe_path(p)
            for p in document["allowed_paths"]
        )

        self.excluded_paths = tuple(
            safe_path(p)
            for p in document["excluded_paths"]
        )

        if not self.allowed_paths:
            raise ScopeError("Approved paths required")

        self.methods = frozenset(document["methods"])

        if not self.methods or not self.methods <= {"GET", "HEAD"}:
            raise ScopeError(
                "Only GET and HEAD currently supported"
            )

        self.max_requests = document["max_requests"]

        if (
            type(self.max_requests) is not int
            or not 1 <= self.max_requests <= 100
        ):
            raise ScopeError("Invalid request budget")

        interval = document["min_interval_seconds"]

        if (
            isinstance(interval, bool)
            or not isinstance(interval, (int, float))
            or not math.isfinite(interval)
            or interval < 1
        ):
            raise ScopeError("Minimum interval is one second")

        self.min_interval = interval
        self.used = 0
        self.last_request = None
        self.stopped = False
        self.lock = threading.Lock()

    @classmethod
    def from_file(cls, path):

        document = json.loads(Path(path).read_text())

        return cls(document)

    def stop(self):

        with self.lock:
            self.stopped = True

    def check_reserved(self, reservation):

        with self.lock:

            if self.stopped:
                raise ScopeError(
                    "Assessment stopped"
                )

            if not self.start <= self.now() < self.end:
                raise ScopeError(
                    "Outside assessment window"
                )

            if (
                reservation["assessment_id"]
                != self.assessment_id
            ):
                raise ScopeError(
                    "Reservation identity mismatch"
                )

            if (
                reservation["request_number"]
                != self.used
                or self.used < 1
            ):
                raise ScopeError(
                    "Invalid active reservation"
                )

            if reservation["method"] not in self.methods:
                raise ScopeError(
                    "HTTP method not authorized"
                )

            scheme, host, port, path = parse_url(
                reservation["url"]
            )

            if (scheme, host, port) != self.origin:
                raise ScopeError(
                    "Destination outside scope"
                )

            if not any(
                within(path, prefix)
                for prefix in self.allowed_paths
            ):
                raise ScopeError(
                    "Path outside scope"
                )

            if any(
                within(path, prefix)
                for prefix in self.excluded_paths
            ):
                raise ScopeError(
                    "Excluded path"
                )

    def reserve(self, method, url):

        with self.lock:

            if self.stopped:
                raise ScopeError("Assessment stopped")

            now = self.now()

            if not self.start <= now < self.end:
                raise ScopeError("Outside assessment window")

            if method not in self.methods:
                raise ScopeError("HTTP method not authorized")

            scheme, host, port, path = parse_url(url)

            if (scheme, host, port) != self.origin:
                raise ScopeError("Destination outside scope")

            if not any(
                within(path, prefix)
                for prefix in self.allowed_paths
            ):
                raise ScopeError("Path outside scope")

            if any(
                within(path, prefix)
                for prefix in self.excluded_paths
            ):
                raise ScopeError("Excluded path")

            if self.used >= self.max_requests:
                raise ScopeError("Request budget exhausted")

            tick = self.monotonic()

            if (
                self.last_request is not None
                and tick - self.last_request < self.min_interval
            ):
                raise ScopeError("Request interval exceeded")

            self.used += 1
            self.last_request = tick

            return {
                "assessment_id": self.assessment_id,
                "request_number": self.used,
                "method": method,
                "url": url,
                "reserved_utc": now.isoformat()
            }
