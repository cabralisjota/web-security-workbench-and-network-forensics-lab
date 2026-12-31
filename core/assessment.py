import http.client
import ipaddress
import json
import socket
import ssl
import tempfile
import os

from pathlib import Path
from datetime import datetime, timezone

from core.scope import ScopeGate, ScopeError, parse_url
from core.audit import AuditLog
from core.dual_stack import connect_https
from core.evidence import EvidenceStore
from core.findings import Finding, FindingState


SECURITY_HEADERS = (
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Strict-Transport-Security"
)


def resolve_destination(host, port, mode):

    addresses = socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )

    candidates = []

    for entry in addresses:

        ip = ipaddress.ip_address(entry[4][0])

        if mode == "training":

            if not ip.is_loopback:
                raise ScopeError(
                    "Training destination must be loopback"
                )

        else:

            if (
                not ip.is_global
                or ip.is_multicast
                or ip.is_reserved
            ):
                raise ScopeError(
                    "Non-public destination rejected"
                )

        candidates.append(ip)

    if not candidates:
        raise ScopeError("No permitted destination")

    candidates.sort(key=lambda ip: ip.version)

    return str(candidates[0])


class PinnedHTTPS(http.client.HTTPSConnection):

    def __init__(self, host, port, ip, context):

        super().__init__(
            host,
            port,
            context=context,
            timeout=6
        )

        self.pinned_ip = ip

    def connect(self):

        raw = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=self.timeout
        )

        try:

            self.sock = self._context.wrap_socket(
                raw,
                server_hostname=self.host
            )

        except Exception:
            raw.close()
            raise


class Assessment:

    def __init__(self, document, output,
                 lab_context=None):

        self.gate = ScopeGate(document)

        if (
            lab_context is not None
            and self.gate.mode != "training"
        ):
            raise ScopeError(
                "Custom TLS trust restricted to training"
            )

        self.context = (
            lab_context
            if lab_context is not None
            else ssl.create_default_context()
        )

        if (
            not self.context.check_hostname
            or self.context.verify_mode != ssl.CERT_REQUIRED
        ):
            raise ScopeError(
                "Certificate verification required"
            )

        self.output = Path(output)

        self.output.mkdir(
            parents=True,
            exist_ok=False,
            mode=0o700
        )

        self.audit = AuditLog(
            self.output / "audit.jsonl",
            self.gate.assessment_id
        )

        self.evidence = EvidenceStore(
            self.output / "evidence"
        )

    def run_one(self, url, method="GET"):

        try:
            reservation = self.gate.reserve(
                method, url
            )

        except ScopeError:

            self.audit.append(
                "REQUEST_DENIED",
                reason="SCOPE_DENIED"
            )

            raise

        number = reservation["request_number"]

        fields = {
            "method": method,
            "url": url,
            "request_number": number
        }

        self.audit.append(
            "REQUEST_RESERVED", **fields
        )

        _, host, port, path = parse_url(url)

        connection = None
        transport_events = []

        def scope_check():
            self.gate.check_reserved(reservation)

        def record_transport(event):

            self.audit.append(
                event["event"],
                ip_version=event["ip_version"],
                error_number=event.get("errno"),
                reason=event.get("reason"),
                **fields
            )

            transport_events.append(event)

        try:

            connection = http.client.HTTPSConnection(
                host,
                port,
                context=self.context,
                timeout=5
            )

            # Do not permit implicit reconnections.
            connection.auto_open = 0

            secured, destination = connect_https(
                host,
                port,
                self.gate.mode,
                scope_check,
                record_transport,
                context=(
                    self.context
                    if self.gate.mode == "training"
                    else None
                )
            )

            connection.sock = secured

            ip = destination.address
            protocol = secured.version()

            scope_check()

            self.audit.append(
                "REQUEST_SENT", **fields
            )

            scope_check()

            connection.request(
                method,
                path,
                headers={
                    "User-Agent": "Workbench-6.2",
                    "Connection": "close"
                }
            )

            response = connection.getresponse()

            status = response.status

            observations = {
                name: response.getheader(name) is not None
                for name in SECURITY_HEADERS
            }

            self.audit.append(
                "RESPONSE_RECEIVED",
                status=status,
                **fields
            )

            response.close()

        except (ssl.SSLError, OSError,
                ScopeError, http.client.HTTPException) as exc:

            reason = (
                "TLS_ERROR"
                if isinstance(exc, ssl.SSLError)
                else "SCOPE_DENIED"
                if isinstance(exc, ScopeError)
                else "NETWORK_ERROR"
            )

            self.audit.append(
                "REQUEST_FAILED",
                reason=reason,
                **fields
            )

            raise

        finally:

            if connection is not None:
                connection.close()

        evidence_record = {
            "assessment_id": self.gate.assessment_id,
            "request_number": number,
            "method": method,
            "target": url,
            "resolved_ip": ip,
            "tls_protocol": protocol,
            "ip_version": destination.version,
            "transport_events": transport_events,
            "http_status": status,
            "header_presence": observations,
            "observed_utc": datetime.now(
                timezone.utc
            ).isoformat()
        }

        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=self.output,
            delete=False,
            encoding="utf-8"
        ) as file:

            json.dump(evidence_record, file)

            temporary = Path(file.name)

        try:

            ref = self.evidence.register(
                temporary,
                "observation",
                "https_assessment"
            )

        finally:

            temporary.unlink()

        findings = []

        if 200 <= status < 300:

            for name, present in observations.items():

                if present:
                    continue

                finding = Finding(
                    title=name + " absent",
                    source_module="https_assessment",
                    finding_class="missing_header",
                    claim_type="configuration",
                    state=FindingState.OBSERVED,
                    evidence=(ref,),
                    method="HTTP response header inspection",
                    rationale=(
                        "Header absent in observed response; "
                        "exploitability not established"
                    )
                )

                self.evidence.verify_finding(finding)

                item = finding.to_dict()
                item["request_number"] = number
                findings.append(item)

        audit_result = self.audit.verify_lifecycle()

        report = {
            "assessment_mode": self.gate.mode,
            "response_status": status,
            "transport": {
                "ip_version": destination.version,
                "tls_protocol": protocol,
                "connection_attempts": sum(
                    event["event"] == "CONNECTION_ATTEMPT"
                    for event in transport_events
                )
            },
            "request_number": number,
            "evidence_id": ref.evidence_id,
            "evidence_sha256": ref.sha256,
            "audit": audit_result,
            "findings": findings,
            "limitations": [
                "Response header presence only",
                "Response bodies not collected",
                "Redirects not followed",
                "No exploit testing performed"
            ]
        }

        report_path = self.output / "report.json"

        fd = os.open(
            report_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(fd, "w") as file:
            json.dump(report, file, indent=2)

        return report
