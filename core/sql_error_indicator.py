import json
import re
import xml.etree.ElementTree as ET

from html.parser import HTMLParser

VERSION = "1.1"
LIMIT = 32768

RULES = {
    "mysql": (
        r"you have an error in your sql syntax",
        r"mysql server version for the right syntax"
    ),
    "postgresql": (
        r"error:\s*syntax error at or near",
        r"psycopg2\.errors\.syntaxerror"
    ),
    "sqlite": (
        r"sqlite3\.operationalerror:",
        r"sqlite3::sqlexception"
    ),
    "mssql": (
        r"microsoft ole db provider for sql server",
        r"microsoft sql server.*incorrect syntax near"
    ),
    "oracle": (
        r"ora-00933\b",
        r"ora-00936\b"
    )
}

DOC = re.compile(
    r"\b(documentation|tutorial|code example|error reference)\b",
    re.I
)

APP = re.compile(
    r"\b(application error|database error|request failed|"
    r"internal server error|unhandled exception)\b",
    re.I
)

ERROR_KEYS = {
    "error", "errors", "message", "detail",
    "exception", "fault", "faultstring",
    "error_description"
}

DOC_KEYS = {
    "documentation", "example", "examples",
    "tutorial", "reference", "help"
}


def matches(text):

    return sorted(
        family for family, patterns in RULES.items()
        if any(re.search(p, text, re.I) for p in patterns)
    )


def result(state, families=(), reason=""):

    return {
        "detector": "sql_error_disclosure",
        "version": VERSION,
        "state": state,
        "families": list(families),
        "reason": reason,
        "vulnerability_confirmed": False,
        "raw_body_retained": False
    }


class Page(HTMLParser):

    def __init__(self):
        super().__init__()
        self.text = []
        self.heading = []
        self.tags = []
        self.has_code = False

    def handle_starttag(self, tag, attrs):

        if tag in ("script", "style", "textarea",
                   "title", "h1", "h2"):
            self.tags.append(tag)

        if tag in ("pre", "code"):
            self.has_code = True

    def handle_endtag(self, tag):

        if tag in self.tags:
            self.tags.remove(tag)

    def handle_data(self, data):

        if any(t in self.tags for t in (
            "script", "style", "textarea"
        )):
            return

        if any(t in self.tags for t in (
            "title", "h1", "h2"
        )):
            self.heading.append(data)

        if "title" not in self.tags:
            self.text.append(data)


def json_messages(value, active=False, depth=0):

    if depth > 64:
        raise ValueError("Depth limit")

    if isinstance(value, dict):

        for key, item in value.items():

            key = key.lower()

            if key in DOC_KEYS:
                continue

            yield from json_messages(
                item,
                active or key in ERROR_KEYS,
                depth + 1
            )

    elif isinstance(value, list):

        for item in value:
            yield from json_messages(
                item, active, depth + 1
            )

    elif isinstance(value, str) and active:
        yield value


def detect(body, mime, status=200, complete=True,
           content_encoding="identity"):

    if (
        not complete
        or len(body) > LIMIT
        or content_encoding.lower() != "identity"
    ):
        return result("NEEDS_MANUAL", reason="body_limit")

    mime = mime.split(";")[0].strip().lower()

    try:

        text = body.decode("utf-8", errors="strict")

        if mime == "application/json":

            value = json.loads(text)

            messages = " ".join(json_messages(value))

            found = matches(messages)

            return result(
                "INDICATOR" if found else "NO_FINDING",
                found, "json_error_context"
            )

        if mime in ("text/html", "application/xhtml+xml"):

            page = Page()
            page.feed(text)
            page.close()

            visible = " ".join(page.text)
            headings = " ".join(page.heading)

            found = matches(visible)

            if not found:
                return result("NO_FINDING")

            if page.has_code and DOC.search(headings):

                if status >= 400:
                    return result(
                        "NEEDS_MANUAL", found,
                        "documentation_error_status_conflict"
                    )

                return result(
                    "NO_FINDING",
                    reason="documentation_context"
                )

            if status >= 400 or APP.search(visible):
                return result(
                    "INDICATOR", found,
                    "application_error_context"
                )

            return result(
                "NEEDS_MANUAL", found,
                "ambiguous_html_context"
            )

        if mime in (
            "application/xml", "text/xml",
            "application/soap+xml"
        ):

            if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
                return result(
                    "NEEDS_MANUAL", reason="xml_declaration"
                )

            root = ET.fromstring(text)

            root_name = root.tag.split("}")[-1].lower()

            if root_name in DOC_KEYS:
                return result("NO_FINDING")

            messages = []

            for node in root.iter():

                name = node.tag.split("}")[-1].lower()

                if name in ERROR_KEYS and node.text:
                    messages.append(node.text)

            found = matches(" ".join(messages))

            return result(
                "INDICATOR" if found else "NO_FINDING",
                found, "xml_error_context"
            )

        if mime == "text/plain":

            found = matches(text)

            if not found:
                return result("NO_FINDING")

            if DOC.search(text[:100]):

                if status >= 400:
                    return result(
                        "NEEDS_MANUAL", found,
                        "documentation_error_status_conflict"
                    )

                return result(
                    "NO_FINDING",
                    reason="documentation_context"
                )

            if status >= 400 or APP.search(text):
                return result(
                    "INDICATOR", found,
                    "plaintext_error_context"
                )

            return result(
                "NEEDS_MANUAL", found,
                "ambiguous_text_context"
            )

        return result(
            "NEEDS_MANUAL", reason="unsupported_mime"
        )

    except (ValueError, RecursionError, ET.ParseError):

        return result(
            "NEEDS_MANUAL", reason="parse_failure"
        )
