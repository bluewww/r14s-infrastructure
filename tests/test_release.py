"""Check delivery gates and saved data without privileged file writes."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import live, observe, transaction


class Release(unittest.TestCase):
    def test_saved_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        helper = root / "transaction.py"
        helper.write_bytes(b"helper")
        helper.chmod(0o600)
        record = root / "transaction.json"
        before = {key: b"original" for key in transaction.FILES}
        after = {key: b"new" for key in transaction.FILES}
        data = {"revision": observe.RELEASE, "engine": "helper"}
        saved = {
            "revision": observe.RELEASE,
            "before": {key: value.hex() for key, value in before.items()},
            "after": {key: value.hex() for key, value in after.items()},
        }
        record.write_text(json.dumps(saved))
        self.enterContext(patch.multiple(transaction, ROOT=root, RECEIPT=record))
        real_stat = Path.stat

        def metadata(p, **kw):
            info = list(real_stat(p, **kw))
            info[4] = 0
            return live.os.stat_result(info)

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
        with patch.object(transaction.os, "geteuid", return_value=0), patch.object(
            transaction.socket, "gethostname", return_value="sandkasten"
        ), patch.object(transaction, "TARGET", "trashbox"):
            with self.assertRaises(RuntimeError):
                transaction.guard()

    def test_reboot_is_distinct_from_timer(self):
        with patch.object(transaction, "locked"), patch.object(
            transaction, "receipt", return_value={"timer": "a", "boot": "current"}
        ), patch.object(transaction, "BOOT_ID") as boot, patch.object(
            transaction, "restore"
        ) as restored:
            boot.read_text.return_value = "current\n"
            transaction.undo("boot")
            transaction.undo("older-timer")
            restored.assert_not_called()
            boot.read_text.return_value = "different\n"
            transaction.undo("boot")
            restored.assert_called_once()

    def test_confirmed_boot_keeps_files(self):
        with patch.object(transaction, "locked"), patch.object(
            transaction, "receipt", return_value={"boot": "previous"}
        ), patch.object(transaction, "restore") as restored:
            transaction.undo("boot")
            restored.assert_not_called()


if __name__ == "__main__":
    unittest.main()
