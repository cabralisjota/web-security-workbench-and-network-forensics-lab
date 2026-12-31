"""Bounded dual-stack HTTPS connection support."""
from core.scope import ScopeError

import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Destination:
    address: str
    version: int


def resolve_candidates(host, port, mode):

    if mode not in (
        "training",
        "website_assessment"
    ):
        raise ScopeError("Unsupported assessment mode")

    records = socket.getaddrinfo(
        host,
        port,
        type=socket.SOCK_STREAM
    )

    candidates = []

    for family, _, _, _, endpoint in records:

        if family not in (
            socket.AF_INET,
            socket.AF_INET6
        ):
            continue

        address = ipaddress.ip_address(
            endpoint[0]
        )

        if getattr(address, "ipv4_mapped", None):
            raise ScopeError(
                "Mapped IPv6 address rejected"
            )

        if mode == "training":
            permitted = address.is_loopback
        else:
            permitted = (
                address.is_global
                and not address.is_multicast
                and not address.is_reserved
                and not address.is_loopback
                and not address.is_link_local
                and not address.is_unspecified
            )

        if not permitted:
            raise ScopeError(
                "Destination outside permitted network"
            )

        candidate = Destination(
            str(address),
            address.version
        )

        if candidate not in candidates:
            candidates.append(candidate)

    if not candidates:
        raise OSError(
            "No permitted destination available"
        )

    # Preserve system address preference,
    # but prioritize the alternate family
    # before additional addresses.

    first = candidates[0]

    alternate = [
        item for item in candidates
        if item.version != first.version
    ]

    remaining = [
        item for item in candidates
        if item != first
    ]

    if alternate:
        second = alternate[0]
        remaining.remove(second)

        return [first, second] + remaining

    return candidates


def connect_https(
    host,
    port,
    mode,
    scope_check,
    record_event,
    context=None,
    max_attempts=3,
    timeout=5,
    total_timeout=15
):

    if not 1 <= max_attempts <= 3:
        raise ScopeError("Invalid attempt limit")

    if not 0 < timeout <= 5:
        raise ScopeError("Invalid connection timeout")

    if not 0 < total_timeout <= 15:
        raise ScopeError("Invalid total timeout")

    if (
        mode != "training"
        and context is not None
    ):
        raise ScopeError(
            "Custom TLS trust is training-only"
        )

    context = (
        context or ssl.create_default_context()
    )

    if (
        not context.check_hostname
        or context.verify_mode
        != ssl.CERT_REQUIRED
    ):
        raise ScopeError(
            "TLS verification must remain enabled"
        )

    scope_check()

    candidates = resolve_candidates(
        host,
        port,
        mode
    )

    deadline = (
        time.monotonic() + total_timeout
    )

    last_error = None

    for candidate in candidates[:max_attempts]:

        scope_check()

        remaining = (
            deadline - time.monotonic()
        )

        if remaining <= 0:
            break

        record_event({
            "event": "CONNECTION_ATTEMPT",
            "ip_version": candidate.version
        })

        try:
            connection = socket.create_connection(
                (candidate.address, port),
                timeout=min(timeout, remaining)
            )

        except OSError as exc:

            last_error = exc

            record_event({
                "event": "CONNECTION_FAILED",
                "ip_version": candidate.version,
                "errno": exc.errno,
                "reason": "NETWORK_ERROR"
            })

            continue

        try:
            scope_check()

            remaining = (
                deadline - time.monotonic()
            )

            if remaining <= 0:
                raise TimeoutError(
                    "Connection budget exhausted"
                )

            connection.settimeout(
                min(timeout, remaining)
            )

            secured = context.wrap_socket(
                connection,
                server_hostname=host
            )

        except BaseException as exc:

            connection.close()

            reason = (
                "TLS_ERROR"
                if isinstance(exc, ssl.SSLError)
                else "SCOPE_DENIED"
                if isinstance(exc, ScopeError)
                else "NETWORK_ERROR"
            )

            record_event({
                "event": "CONNECTION_FAILED",
                "ip_version": candidate.version,
                "errno": getattr(exc, "errno", None),
                "reason": reason
            })

            raise

        try:
            record_event({
                "event": "CONNECTION_VERIFIED",
                "ip_version": candidate.version,
                "tls_version": secured.version()
            })

        except BaseException:
            secured.close()
            raise

        return secured, candidate

    raise OSError(
        "All permitted connection attempts failed"
    ) from last_error
