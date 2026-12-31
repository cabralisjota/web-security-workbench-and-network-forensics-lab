import fcntl
import hashlib
import json
import os
import re

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


class AuditError(ValueError):
    pass


GENESIS = "0" * 64
SCHEMA_VERSION = "1.2"

CONNECTION_EVENTS = {
    "CONNECTION_ATTEMPT",
    "CONNECTION_FAILED",
    "CONNECTION_VERIFIED"
}

EVENTS = {
    "REQUEST_RESERVED",
    "REQUEST_SENT",
    "RESPONSE_RECEIVED",
    "REQUEST_DENIED",
    "REQUEST_FAILED",
    "ASSESSMENT_STOPPED"
} | CONNECTION_EVENTS

REASONS = {
    None,
    "SCOPE_DENIED",
    "RATE_LIMIT",
    "BUDGET_EXHAUSTED",
    "NETWORK_ERROR",
    "TLS_ERROR",
    "STOPPED",
    "OTHER"
}


def canonical_hash(record):

    data = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode()

    return hashlib.sha256(data).hexdigest()


def redact_url(url):

    if url is None:
        return None

    try:
        p = urlsplit(url)
        port = p.port
    except (ValueError, TypeError) as exc:
        raise AuditError("Invalid audit URL") from exc

    if p.scheme not in ("https", "http") or not p.hostname:
        raise AuditError("Invalid audit destination")

    host = p.hostname

    if not re.fullmatch(r"[A-Za-z0-9.:-]+", host):
        raise AuditError("Invalid audit hostname")

    if ":" in host:
        host = "[" + host + "]"

    origin = p.scheme + "://" + host

    if port is not None:
        origin += ":" + str(port)

    return {
        "scheme": p.scheme,
        "origin": origin,
        "path_sha256": hashlib.sha256(
            (p.path or "/").encode()
        ).hexdigest()
    }


class AuditLog:

    def __init__(self, path, assessment_id):

        if not re.fullmatch(
            r"[A-Za-z0-9_-]{1,80}", assessment_id
        ):
            raise AuditError("Invalid assessment ID")

        self.path = Path(path)
        self.assessment_id = assessment_id

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

    def open_log(self):

        fd = os.open(
            self.path,
            os.O_RDWR | os.O_CREAT |
            os.O_APPEND | os.O_NOFOLLOW,
            0o600
        )

        return os.fdopen(fd, "a+", encoding="utf-8")

    def inspect(self, stream, records=None):

        stream.seek(0)

        previous = GENESIS
        count = 0
        schema = None

        for line in stream:

            if not line.endswith("\n"):
                raise AuditError("Incomplete audit record")

            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditError("Malformed audit JSON") from exc

            if not isinstance(record, dict):
                raise AuditError("Invalid audit record")

            version = record.get("schema_version")

            if version not in ("1.1", SCHEMA_VERSION):
                raise AuditError("Unsupported audit schema")

            if schema is None:
                schema = version
            elif schema != version:
                raise AuditError("Mixed audit schemas")

            if record.get("event") in CONNECTION_EVENTS:

                if version != SCHEMA_VERSION:
                    raise AuditError(
                        "Unsupported connection event"
                    )

                if type(record.get("ip_version")) is not int:
                    raise AuditError("Invalid IP version")

                if record["ip_version"] not in (4, 6):
                    raise AuditError("Invalid IP version")

                error_number = record.get("error_number")

                if (
                    error_number is not None
                    and type(error_number) is not int
                ):
                    raise AuditError("Invalid error number")

            digest = record.get("hash")

            if (
                not isinstance(digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", digest)
            ):
                raise AuditError("Invalid record fingerprint")

            content = {
                key: value
                for key, value in record.items()
                if key != "hash"
            }

            if record.get("sequence") != count + 1:
                raise AuditError("Invalid sequence")

            if record.get("previous_hash") != previous:
                raise AuditError("Broken hash chain")

            if record.get("assessment_id") != self.assessment_id:
                raise AuditError("Assessment ID mismatch")

            if record.get("event") not in EVENTS:
                raise AuditError("Unknown audit event")

            if record.get("reason") not in REASONS:
                raise AuditError("Invalid reason code")

            if canonical_hash(content) != digest:
                raise AuditError("Modified audit record")

            if records is not None:
                records.append(record)

            previous = digest
            count += 1

        return {
            "assessment_id": self.assessment_id,
            "count": count,
            "head": previous
        }

    def append(self, event, method=None, url=None,
               request_number=None, status=None,
               reason=None,
               ip_version=None,
               error_number=None):

        if event not in EVENTS:
            raise AuditError("Unknown audit event")

        if method not in (None, "GET", "HEAD"):
            raise AuditError("Method not supported")

        if reason not in REASONS:
            raise AuditError("Invalid reason code")

        if status is not None and (
            type(status) is not int
            or not 100 <= status <= 599
        ):
            raise AuditError("Invalid HTTP status")

        if request_number is not None and (
            type(request_number) is not int
            or request_number < 1
        ):
            raise AuditError("Invalid request number")

        if event in CONNECTION_EVENTS:

            if (
                type(ip_version) is not int
                or ip_version not in (4, 6)
            ):
                raise AuditError("Invalid IP version")

            if (
                error_number is not None
                and type(error_number) is not int
            ):
                raise AuditError("Invalid error number")

            if event == "CONNECTION_FAILED":

                if reason not in (
                    "NETWORK_ERROR",
                    "TLS_ERROR",
                    "SCOPE_DENIED"
                ):
                    raise AuditError(
                        "Connection failure reason required"
                    )

            elif (
                reason is not None
                or error_number is not None
            ):
                raise AuditError(
                    "Unexpected connection error"
                )

        elif (
            ip_version is not None
            or error_number is not None
        ):
            raise AuditError(
                "Unexpected transport metadata"
            )

        target = redact_url(url)

        if event in {
            "REQUEST_RESERVED",
            "REQUEST_SENT",
            "RESPONSE_RECEIVED",
            "REQUEST_FAILED"
        } | CONNECTION_EVENTS:

            if target is None or method is None:
                raise AuditError(
                    "Request destination and method required"
                )

            if request_number is None:
                raise AuditError("Request number required")

        if event == "RESPONSE_RECEIVED" and status is None:
            raise AuditError("Response status required")

        with self.open_log() as stream:

            fcntl.flock(
                stream.fileno(), fcntl.LOCK_EX
            )

            checkpoint = self.inspect(stream)

            if checkpoint["count"]:
                stream.seek(0)
                first = json.loads(stream.readline())

                if first["schema_version"] != SCHEMA_VERSION:
                    raise AuditError(
                        "Legacy audit is read-only"
                    )

            record = {
                "schema_version": SCHEMA_VERSION,
                "assessment_id": self.assessment_id,
                "sequence": checkpoint["count"] + 1,
                "timestamp_utc": datetime.now(
                    timezone.utc
                ).isoformat(),
                "event": event,
                "method": method,
                "target": target,
                "request_number": request_number,
                "status": status,
                "reason": reason,
                "previous_hash": checkpoint["head"]
            }

            if event in CONNECTION_EVENTS:

                record["ip_version"] = ip_version
                record["error_number"] = error_number

            record["hash"] = canonical_hash(record)

            stream.write(json.dumps(record) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

            return record

    def verify(self, expected=None):

        with self.open_log() as stream:

            fcntl.flock(
                stream.fileno(), fcntl.LOCK_EX
            )

            checkpoint = self.inspect(stream)

            if expected is not None and checkpoint != expected:
                raise AuditError(
                    "Trusted checkpoint mismatch"
                )

            return checkpoint


    def verify_lifecycle(self, expected=None,
                         require_complete=True):

        records = []

        with self.open_log() as stream:

            fcntl.flock(
                stream.fileno(), fcntl.LOCK_EX
            )

            checkpoint = self.inspect(stream, records)

        if expected is not None and checkpoint != expected:
            raise AuditError("Trusted checkpoint mismatch")

        requests = {}
        denied = set()
        stopped = False

        for record in records:

            event = record["event"]
            number = record["request_number"]

            if stopped:
                raise AuditError("Event after assessment stop")

            if event == "ASSESSMENT_STOPPED":
                stopped = True
                continue

            if event == "REQUEST_DENIED":

                if number is not None:

                    if number in requests:
                        raise AuditError(
                            "Denied request was reserved or sent"
                        )

                    denied.add(number)

                continue

            if type(number) is not int or number < 1:
                raise AuditError("Invalid request number")

            if number in denied:
                raise AuditError("Denied request processed")

            identity = (
                record["method"],
                record["target"]
            )

            if event == "REQUEST_RESERVED":

                if number in requests:
                    raise AuditError("Duplicate reservation")

                requests[number] = {
                    "state": "reserved",
                    "identity": identity,
                    "attempts": 0,
                    "open_attempt": None,
                    "connection_verified": False
                }

                continue

            if number not in requests:
                raise AuditError("Missing request reservation")

            current = requests[number]

            if current["identity"] != identity:
                raise AuditError("Request identity changed")

            if event in CONNECTION_EVENTS:

                if current["state"] != "reserved":
                    raise AuditError(
                        "Connection event outside reservation"
                    )

                if current["connection_verified"]:
                    raise AuditError(
                        "Connection already verified"
                    )

                version = record["ip_version"]

                if event == "CONNECTION_ATTEMPT":

                    if current["open_attempt"] is not None:
                        raise AuditError(
                            "Previous connection unfinished"
                        )

                    current["attempts"] += 1

                    if current["attempts"] > 3:
                        raise AuditError(
                            "Connection budget exceeded"
                        )

                    current["open_attempt"] = version

                else:

                    if current["open_attempt"] != version:
                        raise AuditError(
                            "Connection attempt mismatch"
                        )

                    current["open_attempt"] = None

                    if event == "CONNECTION_VERIFIED":
                        current["connection_verified"] = True

                continue

            if current["open_attempt"] is not None:
                raise AuditError(
                    "Unfinished connection attempt"
                )

            if event == "REQUEST_SENT":

                if (
                    current["attempts"]
                    and not current["connection_verified"]
                ):
                    raise AuditError(
                        "Request sent without verified connection"
                    )

                if current["state"] != "reserved":
                    raise AuditError("Invalid send sequence")

                current["state"] = "sent"

            elif event == "RESPONSE_RECEIVED":

                if current["state"] != "sent":
                    raise AuditError("Response without send")

                current["state"] = "completed"

            elif event == "REQUEST_FAILED":

                if current["state"] not in ("reserved", "sent"):
                    raise AuditError("Invalid failure sequence")

                current["state"] = "failed"

        unfinished = [
            number
            for number, item in requests.items()
            if item["state"] in ("reserved", "sent")
        ]

        if require_complete and unfinished:
            raise AuditError("Unfinished assessment requests")

        return {
            "checkpoint": checkpoint,
            "requests": len(requests),
            "unfinished": unfinished,
            "stopped": stopped
        }
