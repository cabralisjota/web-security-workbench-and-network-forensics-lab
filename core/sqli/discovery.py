from html.parser import HTMLParser
from urllib.parse import (
    urlsplit, urlunsplit, urljoin, parse_qsl
)

from core.scope import parse_url, within, ScopeError
from core.sqli.model import InjectionPoint, valid_name

MAX_BODY = 32768


def canonical_path(url, gate):

    parts = urlsplit(url)

    canonical = urlunsplit((
        parts.scheme, parts.netloc,
        parts.path or "/", "", ""
    ))

    scheme, host, port, path = parse_url(canonical)

    if (scheme, host, port) != gate.origin:
        raise ScopeError("Different origin")

    if not any(
        within(path, p) for p in gate.allowed_paths
    ):
        raise ScopeError("Outside approved paths")

    if any(
        within(path, p) for p in gate.excluded_paths
    ):
        raise ScopeError("Excluded path")

    return path


def discover_url(url, gate):

    path = canonical_path(url, gate)

    pairs = parse_qsl(
        urlsplit(url).query,
        keep_blank_values=True,
        max_num_fields=64
    )

    return tuple(sorted({
        InjectionPoint(path, "GET", "query", name)
        for name, value in pairs
        if valid_name(name)
    }, key=lambda p: p.name))


class FormParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):

        attributes = dict(attrs)

        if tag == "form":

            self.current = {
                "action": attributes.get("action") or "",
                "method": (
                    attributes.get("method") or "GET"
                ).upper(),
                "fields": []
            }

        elif (
            self.current is not None
            and tag in ("input", "select", "textarea")
        ):

            name = attributes.get("name")

            kind = (
                attributes.get("type") or "text"
            ).lower()

            if (
                valid_name(name)
                and "disabled" not in attributes
                and kind not in (
                    "password", "hidden", "file",
                    "submit", "reset", "button"
                )
            ):
                self.current["fields"].append(name)

    def handle_endtag(self, tag):

        if tag == "form" and self.current is not None:
            self.forms.append(self.current)
            self.current = None


def discover_forms(body, url, gate):

    if len(body) > MAX_BODY:
        raise ValueError("Body size limit")

    canonical_path(url, gate)

    parser = FormParser()
    parser.feed(body.decode("utf-8"))
    parser.close()

    points = set()

    for form in parser.forms:

        method = form["method"]

        if method not in ("GET", "POST"):
            continue

        target = urljoin(url, form["action"])

        try:
            path = canonical_path(target, gate)
        except (ScopeError, ValueError):
            continue

        for name in form["fields"]:

            points.add(InjectionPoint(
                path, method, "form", name
            ))

    return tuple(sorted(
        points,
        key=lambda p: (p.path, p.method, p.name)
    ))
