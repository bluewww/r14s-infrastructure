"""Match a unique alias delivery without reading a real mailbox."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.deployment import aliascheck as check

LOG = """host dovecot: imap-login: Login: user=<bluew>, method=PLAIN, TLS, session=<test>
host postfix/submission/smtpd[12]: ABC: client=private, sasl_method=PLAIN, sasl_username=bluew
host postfix/cleanup[13]: ABC: message-id=<id@example.invalid>
host postfix/qmgr[14]: ABC: from=<balasr@r14s.ch>, size=200, nrcpt=1 (queue active)
"""
HEADER = b"""hdr:
Message-ID: <id@example.invalid>
From: Alias <balasr@r14s.ch>
To: bluew@r14s.ch
Subject: r14s-9c-example

"""


class Mail(unittest.TestCase):
    def test_require_login_and_matching_queue(self):
        self.assertEqual(check.evidence(LOG), (True, {"<id@example.invalid>": 587}))
        self.assertEqual(
            check.evidence(LOG.replace("submission", "smtps"))[1],
            {"<id@example.invalid>": 465},
        )
        self.assertFalse(check.evidence(LOG.replace("TLS", "plain"))[0])
        for changed in (
            LOG.replace("ABC: from", "DEF: from"),
            LOG.replace("sasl_username=bluew", "sasl_username=other"),
        ):
            self.assertEqual(check.evidence(changed)[1], {})

    def test_only_new_mail(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "mail.log"
            path.write_text(LOG)

            def append(delay):
                with path.open("a") as stream:
                    stream.write(LOG)

            status = list(path.stat())
            status[4] = 0
            output = io.StringIO()
            with (
                patch.object(check, "MAIL_LOG", path),
                patch.object(check.os, "fstat", return_value=os.stat_result(status)),
                patch.object(check.secrets, "token_hex", return_value="example"),
                patch.object(check.time, "monotonic", side_effect=[0, 1, 3, 361]),
                patch.object(check.time, "sleep", side_effect=append) as sleep,
                patch.object(
                    check.subprocess, "check_output", return_value=HEADER
                ) as fetch,
                contextlib.redirect_stdout(output),
            ):
                check.verify_client()
            sleep.assert_called_once()
            self.assertEqual(
                fetch.call_args.args[0][-7:],
                [
                    "mailbox",
                    "INBOX",
                    "savedsince",
                    "1h",
                    "HEADER",
                    "Subject",
                    "r14s-9c-example",
                ],
            )
            self.assertIn("587", output.getvalue())
            self.assertNotIn("example.invalid", output.getvalue())

    def test_wrong_headers(self):
        with patch.object(check.subprocess, "check_output") as fetch:

            def matched():
                return check.delivered(
                    "r14s-9c-example", {"<id@example.invalid>": 587}, 10
                )

            for value in (b"id@", b"9c-example"):
                fetch.return_value = HEADER.replace(value, b"unrelated")
                self.assertIsNone(matched())
            for value in (b"balasr", b"bluew"):
                fetch.return_value = HEADER.replace(value, b"unrelated")
                with self.assertRaises(RuntimeError):
                    matched()


if __name__ == "__main__":
    unittest.main()
