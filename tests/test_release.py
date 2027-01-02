"""Check delivery gates and saved data without privileged file writes."""

import io
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.controller import transaction
from tools.deployment import live


class VerifyInstalled(unittest.TestCase):
    def setUp(self):
        self.tx = Mock(FILES=transaction.FILES)
        self.tx.current.return_value = {p: b"new" for p in transaction.FILES}
        self.tx.RECEIPT.read_bytes.return_value = b"saved"
        self.data: live.ReleaseData = dict(
            revision="a" * 40,
            mail="unused",
            engine="unused",
            verify_only=True,
            client_test=False,
            before={p: "old" for p in transaction.FILES},
            after={p: "new" for p in transaction.FILES},
        )
        self.enterContext(patch.dict(os.environ, SUDO_USER="bluew"))
        self.enterContext(patch.object(os, "umask"))
        self.enterContext(patch.object(sys, "stdout", io.StringIO()))
        self.enterContext(patch.object(live, "module", return_value=self.tx))
        self.flow = Mock()
        self.flow.check.return_value.mail_logs.return_value = {}
        self.enterContext(
            patch.multiple(
                live,
                quiet=Mock(),
                run=Mock(side_effect=AssertionError("service start")),
                check=self.flow.check,
                verify_rollback=self.flow.recovery,
                verify_mail=self.flow.mail,
                confirm=self.flow.public,
            )
        )

    def tearDown(self):
        self.tx.deploy.assert_not_called()
        self.tx.rollback.assert_not_called()
        self.tx.schedule.assert_not_called()

    def test_only_verified_release_sends_one_message(self):
        live.main(self.data, "a" * 32)
        self.assertEqual(
            [step[0] for step in self.flow.method_calls],
            ["recovery", "check", "mail", "public", "check", "recovery"],
        )
        self.assertEqual(self.flow.mail.call_args_list, [call(self.data)])
        for check in self.flow.recovery.call_args_list:
            self.assertEqual(check.kwargs, {"pending": False})

    def test_refuse_uninstalled_release(self):
        self.tx.current.return_value = {p: b"old" for p in transaction.FILES}
        with self.assertRaisesRegex(RuntimeError, "confirmed reporting update"):
            live.main(self.data, "a" * 32)
        self.flow.mail.assert_not_called()

    def test_refuse_missing_rollback(self):
        self.flow.recovery.side_effect = RuntimeError("missing record")
        with self.assertRaisesRegex(RuntimeError, "missing record"):
            live.main(self.data, "a" * 32)
        self.flow.mail.assert_not_called()

    def test_changed_record_fails_without_retry(self):
        self.tx.RECEIPT.read_bytes.side_effect = [b"saved", b"other"]
        with self.assertRaisesRegex(RuntimeError, "record changed"):
            live.main(self.data, "a" * 32)
        self.flow.mail.assert_called_once()


class Release(unittest.TestCase):
    def test_saved_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        helper = root / "transaction.py"
        helper.write_bytes(b"helper")
        helper.chmod(0o600)
        record = root / "transaction.json"
        before = {key: b"original" for key in transaction.FILES}
        after = {key: b"new" for key in transaction.FILES}
        data: live.RecoveryData = {"revision": "a" * 40, "engine": "helper"}
        saved = {
            "boot": "1636cc48-4561-4da2-8908-349e4e165270",
            "revision": "a" * 40,
            "before": {key: value.hex() for key, value in before.items()},
            "after": {key: value.hex() for key, value in after.items()},
        }
        record.write_text(json.dumps(saved))
        self.enterContext(patch.multiple(transaction, ROOT=root, RECEIPT=record))
        real_stat = Path.stat

        def metadata(p, **kw):
            info = list(real_stat(p, **kw))
            info[4] = 0
            return os.stat_result(info)

        with patch.object(Path, "stat", metadata):
            live.recovery_ready(transaction, data, before, after)
            helper.write_bytes(b"altered helper")
            with self.assertRaises(RuntimeError):
                live.recovery_ready(transaction, data, before, after)
            helper.write_bytes(b"helper")
            saved["before"][transaction.FILES[0]] = "00"
            record.write_text(json.dumps(saved))
            with self.assertRaises(RuntimeError):
                live.recovery_ready(transaction, data, before, after)

    def test_wrong_host(self):
        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(socket, "gethostname", return_value="sandkasten"),
            patch.object(transaction, "TARGET", "trashbox"),
        ):
            with self.assertRaises(RuntimeError):
                transaction.guard()


if __name__ == "__main__":
    unittest.main()
