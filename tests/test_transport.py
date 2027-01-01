"""Check SMTP envelopes and deployment confirmation without a network."""

import io
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.controller import transport as t

TOKEN = "a" * 32


class Transport(unittest.TestCase):
    def test_envelope_only(self):
        with patch.object(t.smtplib, "SMTP") as smtp:
            c = smtp.return_value
            c.ehlo.return_value = (250, b"")
            c.has_extn.side_effect = lambda name: name == "starttls"
            c.mail.return_value = c.rset.return_value = (250, b"")
            c.rcpt.side_effect = lambda addr: (
                (554, b"Sender address rejected")
                if c.mail.call_count == 2
                else (250, b"ok")
            )
            senders = {"balasr@r14s.ch", "one@r14s.ch", "two@r14s.ch", "three@r14s.ch"}
            t.smtp(25, senders)
            for addr in senders | {t.USER}:
                self.assertIn(call(addr), c.rcpt.call_args_list)
            self.assertEqual(c.rset.call_count, 2)
            c.data.assert_not_called()
            c.sendmail.assert_not_called()
            c.login.assert_not_called()

    def test_preflight_refuses_incomplete_sender_map(self):
        with patch.object(
            t.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, b"balasr@r14s.ch\n"),
        ), patch.object(t, "smtp") as smtp:
            with self.assertRaises(RuntimeError):
                t.preflight()
            smtp.assert_not_called()

    def terminal(self):
        self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(t.os, "getuid", return_value=1000))
        self.enterContext(patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())))

    def test_confirmation_requires_success(self):
        self.terminal()
        original = subprocess.Popen
        code = "final-" + TOKEN

        def connection(args, **kw):
            self.assertIn("-oStrictHostKeyChecking=yes", args)
            self.assertIn("-oClearAllForwardings=yes", args)
            self.assertIn("-oControlPath=none", args)
            if "-tt" in args:
                script = f"print('CHECK-{code}\\r')"
            else:
                compile(shlex.split(args[-1])[-2], "remote", "exec")
                script = f"import sys; print('READY-{code}',flush=True); sys.exit(sys.stdin.readline().strip()!='OK-{code}')"
            return original([sys.executable, "-IB", "-c", script], **kw)

        with patch.object(t.subprocess, "Popen", connection), patch.object(
            t, "preflight"
        ) as checks:
            t.launch("test", TOKEN, False)
            checks.assert_called_once()
            checks.side_effect = RuntimeError("failed probe")
            with self.assertRaisesRegex(RuntimeError, "failed probe"):
                t.launch("test", TOKEN, False)

    def test_missing_checkpoint(self):
        self.terminal()
        original = subprocess.Popen

        def no_checkpoint(*args, **kw):
            return original(["/usr/bin/true"], **kw)

        with patch.object(t.subprocess, "Popen", no_checkpoint):
            with self.assertRaises(RuntimeError):
                t.launch("test", TOKEN, False)

    def test_rollback_runs_before_probes(self):
        self.terminal()
        with patch.object(
            t.subprocess, "call", return_value=0
        ) as restore, patch.object(
            t, "preflight", side_effect=RuntimeError("failed probe")
        ):
            with self.assertRaisesRegex(RuntimeError, "failed probe"):
                t.launch("restore", TOKEN, True)
            self.assertEqual(restore.call_args.args[0][-1], "restore")


if __name__ == "__main__":
    unittest.main()
