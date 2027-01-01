"""Bounded structural HTTP response inspection."""

import json
import time
import http.client

from collections import Counter
from email.message import Message
from html.parser import HTMLParser

DEFAULT_LIMIT = 32768
HARD_LIMIT = 65536


class BodyInspectionError(ValueError):
    pass


def validate_limit(limit):

    if (
        type(limit) is not int
        or not 1 <= limit <= HARD_LIMIT
    ):

        raise BodyInspectionError(
            "Invalid body inspection limit"
        )


class StructureParser(HTMLParser):

    def __init__(self):

        super().__init__(convert_charrefs=True)

        self.counts = Counter()
        self.text_container = None

    def handle_endtag(self, tag):

        if tag == self.text_container:
            self.text_container = None

    def handle_starttag(self, tag, attrs):

        if self.text_container:
            return

        if tag in ("textarea", "title"):

            self.text_container = tag

        attrs = dict(attrs)

        if tag == "form":

            self.counts["forms"] += 1

            method = (
                attrs.get("method") or "get"
            ).strip().lower()

            if method == "get":
                self.counts["get_forms"] += 1
            elif method == "post":
                self.counts["post_forms"] += 1
            else:
                self.counts["other_forms"] += 1

        elif tag == "input":

            self.counts["inputs"] += 1

            if (
                attrs.get("type") or ""
            ).lower() == "password":

                self.counts["password_inputs"] += 1

        elif tag == "script":

            self.counts["scripts"] += 1

            key = (
                "script_references"
                if attrs.get("src")
                else "inline_scripts"
            )

            self.counts[key] += 1

        elif tag == "iframe":

            self.counts["iframes"] += 1

        elif tag == "a" and attrs.get("href"):

            self.counts["link_references"] += 1

        elif tag == "meta":

            if (
                attrs.get("http-equiv") or ""
            ).lower() == "content-security-policy":

                self.counts["csp_meta_elements"] += 1


def unique_keys(items):

    result = {}

    for key, value in items:

        if key in result:

            raise BodyInspectionError(
                "Duplicate JSON key"
            )

        result[key] = value

    return result


def reject_constant(value):

    raise BodyInspectionError(
        "Invalid JSON constant"
    )


def inspect_json(text):

    document = json.loads(
        text,
        object_pairs_hook=unique_keys,
        parse_constant=reject_constant
    )

    counts = Counter()

    stack = [(document, 0)]
    depth_max = 0

    while stack:

        item, depth = stack.pop()

        depth_max = max(depth_max, depth)

        if isinstance(item, dict):

            counts["objects"] += 1
            counts["properties"] += len(item)

            stack.extend(
                (value, depth + 1)
                for value in item.values()
            )

        elif isinstance(item, list):

            counts["arrays"] += 1
            counts["array_items"] += len(item)

            stack.extend(
                (value, depth + 1)
                for value in item
            )

        else:

            counts["scalar_values"] += 1

    return {
        "format": "json",
        "objects": counts["objects"],
        "arrays": counts["arrays"],
        "properties": counts["properties"],
        "array_items": counts["array_items"],
        "scalar_values": counts["scalar_values"],
        "maximum_depth": depth_max
    }


def inspect_html(text):

    parser = StructureParser()

    parser.feed(text)
    parser.close()

    fields = (
        "forms",
        "get_forms",
        "post_forms",
        "other_forms",
        "inputs",
        "password_inputs",
        "scripts",
        "script_references",
        "inline_scripts",
        "iframes",
        "link_references",
        "csp_meta_elements"
    )

    return {
        "format": "html",

        **{
            name: parser.counts[name]
            for name in fields
        }
    }


def result(status, **fields):

    return {
        "status": status,

        "finding_state": (
            "OBSERVED"
            if status == "INSPECTED"
            else None
        ),

        "claim_type": "structural_observation",
        "vulnerability_confirmed": False,
        "raw_body_retained": False,

        **fields
    }


def inspect_response(
    response,
    method="GET",
    limit=DEFAULT_LIMIT,
    mode="structure"
):

    validate_limit(limit)

    if mode not in ("structure", "sql_error"):
        raise BodyInspectionError("Invalid inspection mode")

    def finish(status, **fields):

        if mode == "sql_error":
            fields.setdefault(
                "claim_type", "sql_error_indicator"
            )
            fields.setdefault(
                "finding_state", "NEEDS_MANUAL"
            )
            fields.setdefault(
                "detector_state", "NEEDS_MANUAL"
            )

        return result(status, **fields)

    if method == "HEAD":
        return finish("SKIPPED_HEAD")

    if (
        not (
            200 <= response.status < 300
            or (
                mode == "sql_error"
                and 400 <= response.status < 600
            )
        )
        or response.status in (204, 205)
        or (
            mode == "sql_error"
            and response.status == 206
        )
    ):
        return finish("SKIPPED_RESPONSE_STATUS")

    headers = {}

    for name, value in response.getheaders():

        headers.setdefault(
            name.lower(),
            []
        ).append(value)

    if mode == "sql_error" and "content-range" in headers:
        return finish("SKIPPED_PARTIAL_RESPONSE")

    types = headers.get("content-type", [])

    if len(types) != 1:
        return finish("SKIPPED_CONTENT_TYPE")

    message = Message()

    message["Content-Type"] = types[0]

    mime = message.get_content_type()

    is_json = (
        mime == "application/json"
        or (
            mime.startswith("application/")
            and mime.endswith("+json")
        )
    )

    if (
        mime not in (
            "text/html",
            "application/xhtml+xml"
        )
        and not is_json
        and not (
            mode == "sql_error"
            and (
                mime in (
                    "text/plain",
                    "text/xml",
                    "application/xml",
                    "application/soap+xml"
                )
                or (
                    mime.startswith("application/")
                    and mime.endswith("+xml")
                )
            )
        )
    ):

        return finish("SKIPPED_UNSUPPORTED_TYPE")

    encodings = headers.get(
        "content-encoding", []
    )

    if encodings and (
        len(encodings) != 1
        or encodings[0].strip().lower()
        != "identity"
    ):

        return finish("SKIPPED_CONTENT_ENCODING")

    lengths = headers.get(
        "content-length", []
    )

    transfers = headers.get(
        "transfer-encoding", []
    )

    if transfers and (
        lengths
        or len(transfers) != 1
        or transfers[0].strip().lower()
        != "chunked"
    ):

        return finish("SKIPPED_AMBIGUOUS_LENGTH")

    expected = None

    if lengths:

        value = lengths[0].strip()

        if (
            len(lengths) != 1
            or not value.isascii()
            or not value.isdigit()
            or len(value) > 12
        ):

            return finish("SKIPPED_AMBIGUOUS_LENGTH")

        expected = int(value)

        if expected > limit:

            return finish("SKIPPED_SIZE_LIMIT")

    charset = (
        message.get_content_charset()
        or "utf-8"
    ).lower()

    if charset not in (
        "utf-8",
        "utf8",
        "ascii",
        "us-ascii"
    ):

        return finish(
            "SKIPPED_UNSUPPORTED_CHARSET"
        )

    data = bytearray()

    deadline = time.monotonic() + 5

    try:

        while len(data) <= limit:

            if time.monotonic() >= deadline:

                return finish(
                    "INCOMPLETE_TIME_LIMIT"
                )

            chunk = response.read1(
                min(
                    4096,
                    limit + 1 - len(data)
                )
            )

            if time.monotonic() >= deadline:

                return finish(
                    "INCOMPLETE_TIME_LIMIT"
                )

            if not chunk:
                break

            data.extend(chunk)

            if len(data) > limit:

                return finish(
                    "SKIPPED_SIZE_LIMIT"
                )

    except (
        OSError,
        ValueError,
        http.client.HTTPException
    ):

        return finish("INCOMPLETE_READ")

    if (
        expected is not None
        and len(data) != expected
    ):

        return finish("INCOMPLETE_LENGTH")

    try:

        text = data.decode(
            charset,
            errors="strict"
        )

        if mode == "sql_error":

            from core.sql_error_indicator import detect

            detector_mime = mime

            if is_json:
                # Preserve existing strict JSON validation.
                inspect_json(text)
                detector_mime = "application/json"

            elif (
                mime.startswith("application/")
                and mime.endswith("+xml")
                and mime != "application/xhtml+xml"
            ):
                detector_mime = "application/xml"

            decision = detect(
                text.encode("utf-8"),
                detector_mime,
                response.status
            )

            state = decision["state"]

            return finish(
                "INSPECTED",
                bytes_inspected=len(data),
                detector=decision["detector"],
                detector_version=decision["version"],
                detector_state=state,
                finding_state=(
                    None if state == "NO_FINDING"
                    else state
                ),
                families=decision["families"],
                detector_reason=decision["reason"]
            )

        structure = (
            inspect_json(text)
            if is_json
            else inspect_html(text)
        )

    except (
        ValueError,
        UnicodeError,
        RecursionError
    ):

        return finish("PARSE_ERROR")

    return finish(
        "INSPECTED",
        bytes_inspected=len(data),
        structure=structure
    )

