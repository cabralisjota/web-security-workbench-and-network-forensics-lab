import errno
import socket
import ssl
import unittest

from unittest.mock import patch, Mock

from core.dual_stack import (
    resolve_candidates,
    connect_https
)


def ipv4(address):
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        (address, 443)
    )


def ipv6(address):
    return (
        socket.AF_INET6,
        socket.SOCK_STREAM,
        6,
        "",
        (address, 443, 0, 0)
    )


class DualStackTests(unittest.TestCase):

    def test_ipv4_only(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[ipv4("8.8.8.8")]
        ):
            result = resolve_candidates(
                "example.test",
                443,
                "website_assessment"
            )

        self.assertEqual(result[0].version, 4)

    def test_ipv6_only(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv6("2001:4860:4860::8888")
            ]
        ):
            result = resolve_candidates(
                "example.test",
                443,
                "website_assessment"
            )

        self.assertEqual(result[0].version, 6)

    def test_dual_stack(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv4("8.8.4.4"),
                ipv6("2001:4860:4860::8888")
            ]
        ):
            result = resolve_candidates(
                "example.test",
                443,
                "website_assessment"
            )

        self.assertEqual(
            [item.version for item in result],
            [4, 6, 4]
        )

    def test_duplicate_addresses(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv4("8.8.8.8")
            ]
        ):
            result = resolve_candidates(
                "example.test",
                443,
                "website_assessment"
            )

        self.assertEqual(len(result), 1)

    def test_private_ipv4_rejected(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("192.168.1.1")
            ]
        ):
            with self.assertRaises(ValueError):

                resolve_candidates(
                    "example.test",
                    443,
                    "website_assessment"
                )

    def test_private_ipv6_rejected(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv6("fd00::1")
            ]
        ):
            with self.assertRaises(ValueError):

                resolve_candidates(
                    "example.test",
                    443,
                    "website_assessment"
                )

    def test_mixed_dns_rejected(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv4("127.0.0.1")
            ]
        ):
            with self.assertRaises(ValueError):

                resolve_candidates(
                    "example.test",
                    443,
                    "website_assessment"
                )

    def test_training_loopback(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("127.0.0.1"),
                ipv6("::1")
            ]
        ):
            result = resolve_candidates(
                "localhost",
                443,
                "training"
            )

        self.assertEqual(len(result), 2)

    def test_training_external_rejected(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8")
            ]
        ):
            with self.assertRaises(ValueError):

                resolve_candidates(
                    "example.test",
                    443,
                    "training"
                )

    def test_ipv4_failure_ipv6_fallback(self):

        events = []

        context = Mock()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        secured = Mock()
        secured.version.return_value = "TLSv1.3"

        context.wrap_socket.return_value = secured

        scope_check = Mock()

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv6("2001:4860:4860::8888")
            ]
        ), patch(
            "socket.create_connection",
            side_effect=[
                OSError(
                    errno.ENETUNREACH,
                    "Network unreachable"
                ),
                Mock()
            ]
        ) as connection, patch(
            "ssl.create_default_context",
            return_value=context
        ):

            _, destination = connect_https(
                "example.test",
                443,
                "website_assessment",
                scope_check,
                events.append
            )

        self.assertEqual(destination.version, 6)
        self.assertEqual(connection.call_count, 2)

        self.assertEqual(
            [event["event"] for event in events],
            [
                "CONNECTION_ATTEMPT",
                "CONNECTION_FAILED",
                "CONNECTION_ATTEMPT",
                "CONNECTION_VERIFIED"
            ]
        )

        self.assertEqual(
            scope_check.call_count,
            4
        )

        context.wrap_socket.assert_called_once()

    def test_attempt_limit(self):

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv4("8.8.4.4"),
                ipv6("2001:4860:4860::8888")
            ]
        ), patch(
            "socket.create_connection",
            side_effect=OSError("Unavailable")
        ) as connection:

            with self.assertRaises(OSError):

                connect_https(
                    "example.test",
                    443,
                    "website_assessment",
                    lambda: None,
                    lambda event: None,
                    max_attempts=2
                )

        self.assertEqual(connection.call_count, 2)

    def test_invalid_certificate_stops(self):

        context = Mock()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        context.wrap_socket.side_effect = (
            ssl.SSLCertVerificationError(
                "Certificate rejected"
            )
        )

        raw_socket = Mock()

        with patch(
            "socket.getaddrinfo",
            return_value=[
                ipv4("8.8.8.8"),
                ipv6("2001:4860:4860::8888")
            ]
        ), patch(
            "socket.create_connection",
            return_value=raw_socket
        ) as connection, patch(
            "ssl.create_default_context",
            return_value=context
        ):

            with self.assertRaises(
                ssl.SSLCertVerificationError
            ):

                connect_https(
                    "example.test",
                    443,
                    "website_assessment",
                    lambda: None,
                    lambda event: None
                )

        self.assertEqual(connection.call_count, 1)
        raw_socket.close.assert_called_once()

    def test_scope_denial_no_connection(self):

        with patch(
            "socket.create_connection"
        ) as connection:

            with self.assertRaises(PermissionError):

                connect_https(
                    "example.test",
                    443,
                    "website_assessment",
                    Mock(
                        side_effect=PermissionError
                    ),
                    lambda event: None
                )

        connection.assert_not_called()

    def test_insecure_tls_rejected(self):

        context = ssl._create_unverified_context()

        with self.assertRaises(ValueError):

            connect_https(
                "localhost",
                443,
                "training",
                lambda: None,
                lambda event: None,
                context=context
            )


if __name__ == "__main__":
    unittest.main()
