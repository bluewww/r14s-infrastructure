"""Exercise certificate checks and public probe retries without network access."""

import hashlib
import io
import runpy
import ssl
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

LIB = Path(__file__).resolve().parents[1] / "files/usr/local/lib"
network = runpy.run_path(str(LIB / "r14s-7b-network.py"))
probe = network["probe"]
tls_check = runpy.run_path(str(LIB / "r14s-monitor/check.py"))["tls_check"]


class Network(unittest.TestCase):
    def test_public_mail_certificates(self):
        for port, transport in (
            (25, "smtplib.SMTP"),
            (587, "smtplib.SMTP"),
            (465, "smtplib.SMTP_SSL"),
            (143, "imaplib.IMAP4"),
            (993, "imaplib.IMAP4_SSL"),
        ):
            with (
                self.subTest(port=port),
                patch("socket.create_connection", side_effect=AssertionError),
                patch("ssl.create_default_context") as context,
                patch(transport) as connect,
            ):
                client = connect.return_value
                client.sock = Mock(spec=ssl.SSLSocket)
                client.sock.getpeercert.return_value = b"leaf"
                client.ehlo.return_value = (250, b"")
                client.has_extn.side_effect = (
                    [True] if port == 465 else [False, port == 587]
                )
                client.capabilities = ("STARTTLS",)
                client.capability.return_value = ("OK", [])
                self.assertEqual(
                    network["endpoint"](port), hashlib.sha256(b"leaf").hexdigest()
                )
                if port in (465, 993):
                    key = "context" if port == 465 else "ssl_context"
                    self.assertIs(connect.call_args.kwargs[key], context.return_value)
                    client.starttls.assert_not_called()
                elif port == 143:
                    client.starttls.assert_called_once_with(context.return_value)
                else:
                    client.starttls.assert_called_once_with(
                        context=context.return_value
                    )

    def test_submission_uses_public_tls_identity_even_on_loopback(self):
        name = "mail.r14s.ch"
        for external, address in ((False, "127.0.0.1"), (True, name)):
            with (
                self.subTest(external=external),
                patch("socket.create_connection") as connect,
                patch("ssl.create_default_context") as context,
            ):
                raw = connect.return_value
                raw.makefile.return_value = io.BytesIO(
                    b"220 ready\r\n250-test\r\n250 STARTTLS\r\n220 begin TLS\r\n"
                )
                secure = Mock(spec=ssl.SSLSocket)
                secure.makefile.return_value = io.BytesIO(
                    b"250-test\r\n250 AUTH PLAIN\r\n221 bye\r\n"
                )
                secure.getpeercert.return_value = {
                    "notAfter": "Dec 31 00:00:00 2099 GMT"
                }
                wrap = context.return_value.wrap_socket
                wrap.return_value = secure
                tls_check(587, external)
                self.assertEqual(connect.call_args.args[0], (address, 587))
                wrap.assert_called_once_with(raw, server_hostname=name)

    def test_missing_or_invalid_expiry_fails_tls_check(self):
        with (
            patch("socket.create_connection"),
            patch("ssl.create_default_context") as context,
        ):
            secure = Mock(spec=ssl.SSLSocket)
            context.return_value.wrap_socket.return_value.__enter__.return_value = (
                secure
            )
            for cert in (
                None,
                {},
                {"notAfter": 42},
                {"notAfter": "Jan 1 00:00:00 2000 GMT"},
            ):
                with self.subTest(cert=cert), self.assertRaises(ValueError):
                    secure.getpeercert.return_value = cert
                    tls_check(443)

    def test_probe_retries_only_failed_checks_and_reports_fixed_labels(self):
        def endpoint(port, name):
            if port == 25:
                raise ssl.SSLError("private details")
            return "fingerprint"

        with (
            patch("time.sleep") as sleep,
            patch.dict(
                probe.__globals__,
                RECORDS=[],
                reverse=Mock(side_effect=[TimeoutError, True]),
                ssh_banner=lambda: True,
                endpoint=endpoint,
            ),
        ):
            result = probe()
        self.assertEqual(sleep.call_args_list, [call(0), call(5), call(20)])
        self.assertEqual(result["failed"], ["mail.r14s.ch/25"])
        self.assertTrue(result["ok"]["Reverse DNS"])
        self.assertNotIn("private details", str(result))


if __name__ == "__main__":
    unittest.main()
