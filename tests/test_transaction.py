"""Exercise saved transactions with temporary files and a simulated timer."""

import hashlib
import json
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog
from tools.controller import observe, release, transaction as tx
from tools.deployment import live


class Transactions(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.boot = root / "boot_id"
        self.boot.write_text("1636cc48-4561-4da2-8908-349e4e165270\n")
        self.record = root / "transaction.json"
        self.before = {p: b"old\x00" for p in tx.FILES}
        self.after = {p: b"new\xff" for p in tx.FILES}
        self.files = self.before.copy()
        self.timer = Mock()
        self.simulate(tx)

    def simulate(self, module):
        self.enterContext(
            patch.multiple(
                module,
                subprocess=Mock(run=self.timer),
                ROOT=self.record.parent,
                BOOT_ID=self.boot,
                RECEIPT=self.record,
                locked=nullcontext,
                install_boot=Mock(),
                read=self.files.__getitem__,
                write=self.write,
            )
        )

    def write(self, path, data, mode):
        if path == self.record:
            self.assertEqual(mode, 0o600)
            path.write_bytes(data)
        else:
            self.assertIn(str(path), tx.FILES)
            self.files[str(path)] = data

    def expected(self):
        return {
            "before": {p: "6f6c6400" for p in tx.FILES},
            "after": {p: "6e6577ff" for p in tx.FILES},
            "revision": "a" * 40,
            "boot": self.boot.read_text().strip(),
        }

    def deploy(self, verify):
        return tx.deploy(self.before, self.after, verify, revision="a" * 40)

    def test_confirm_retry_and_manual_rollback(self):
        def verify():
            self.assertTrue(tx.armed())
            self.assertEqual(self.files, self.after)
            timer = json.loads(self.record.read_bytes())["timer"]
            self.assertRegex(timer, r"^r14s-undo-[0-9a-f]{24}$")
            self.assertIn("--unit=" + timer, self.timer.call_args.args[0])
            self.assertEqual(
                self.record.read_bytes(),
                json.dumps({**self.expected(), "timer": timer}).encode(),
            )

        self.assertFalse(tx.rollback())
        self.assertTrue(self.deploy(verify))
        self.assertFalse(tx.armed())
        self.assertEqual(self.record.read_bytes(), json.dumps(self.expected()).encode())
        self.assertFalse(self.deploy(lambda: self.fail("verified twice")))
        self.assertTrue(tx.rollback())
        self.assertEqual(self.files, self.before)
        self.assertFalse(self.record.exists())
        self.assertFalse(tx.rollback())

    def test_receipt_format_one(self):
        report = release.parse((catalog.ROOT / release.DEFINITION).read_bytes())
        source = observe.git("show", report.rollback + ":tools/transaction.py")
        self.assertEqual(
            hashlib.sha256(source).hexdigest(), report.helpers["transaction.py"]
        )
        helper = live.module("transaction", source.decode())
        self.assertEqual(helper.FILES, report.paths)
        self.simulate(helper)

        def round_trip(state: type[tx.Pending] | type[tx.Confirmed]):
            original = self.record.read_bytes()
            record = tx.read_record()
            assert isinstance(record, state)
            tx.save(record)
            self.assertEqual(self.record.read_bytes(), original)

        helper.deploy(
            self.before,
            self.after,
            lambda: round_trip(tx.Pending),
            source=source,
            revision=report.approved,
        )
        round_trip(tx.Confirmed)
        self.assertTrue(helper.rollback())
        self.assertEqual(self.files, self.before)

    def test_invalid_receipts_stop_before_rollback(self):
        self.files.update(self.after)
        saved = self.expected()
        invalid_records = [
            b"{",
            b"null",
            b"{}",
            b"[]",
            json.dumps(saved).replace("{", '{"boot": "duplicate",', 1).encode(),
        ]
        for change in (
            {"timer": None},
            {"timer": ""},
            {"timer": "other.timer"},
            {"boot": ""},
            {"revision": 42},
            {"extra": True},
            {"before": {}},
            {"after": None},
            {"before": {**saved["before"], "/other": "00"}},
            {"before": {**saved["before"], tx.FILES[0]: "abc"}},
            {"after": {**saved["after"], tx.FILES[0]: "zz"}},
        ):
            invalid_records.append(json.dumps({**saved, **change}).encode())
        for invalid in invalid_records:
            with self.subTest(invalid=invalid):
                self.record.write_bytes(invalid)
                with self.assertRaises(RuntimeError):
                    tx.rollback()
                self.assertEqual(self.record.read_bytes(), invalid)
                self.assertEqual(self.files, self.after)
                self.timer.assert_not_called()

    def test_failed_verification_restores_originals(self):
        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            self.deploy(Mock(side_effect=RuntimeError("verification failed")))
        self.assertEqual(self.files, self.before)
        self.assertFalse(self.record.exists())

    def test_timeout_cannot_be_confirmed(self):
        def timeout():
            timer = json.loads(self.record.read_bytes())["timer"]
            tx.undo(timer)

        with self.assertRaises(RuntimeError):
            self.deploy(timeout)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.files, self.before)

    def test_changed_receipt_cannot_replace_originals(self):
        original = self.before.copy()

        def change():
            data = json.loads(self.record.read_bytes())
            data["before"][tx.FILES[0]] = "00"
            self.record.write_text(json.dumps(data))
            self.before.clear()

        with self.assertRaises(RuntimeError):
            self.deploy(change)
        self.assertEqual(self.files, original)
        self.assertFalse(self.record.exists())

    def test_replaced_timer_keeps_its_own_transaction(self):
        replacement = {**self.expected(), "timer": "r14s-undo-" + "b" * 24}

        def replace_timer():
            self.record.write_text(json.dumps(replacement))

        with self.assertRaises(RuntimeError):
            self.deploy(replace_timer)
        self.assertEqual(json.loads(self.record.read_bytes()), replacement)
        self.assertEqual(self.files, self.after)

    def test_confirmed_boot_keeps_files(self):
        self.files.update(self.after)
        saved = self.expected()
        self.record.write_text(json.dumps(saved))
        self.boot.write_text("0a36ca1f-73db-4004-897b-95b14099bf03\n")
        tx.undo("boot")
        self.assertEqual(self.files, self.after)
        self.assertEqual(json.loads(self.record.read_bytes()), saved)

    def test_timer_and_boot(self):
        timer = "r14s-undo-" + "a" * 24
        saved = {**self.expected(), "timer": timer}
        for reason in ("timer", "reboot"):
            with self.subTest(reason=reason):
                self.files.update(self.after)
                self.record.write_text(json.dumps(saved))
                tx.undo("boot")
                tx.undo("r14s-undo-" + "b" * 24)
                self.assertEqual(self.files, self.after)
                if reason == "reboot":
                    self.boot.write_text("0a36ca1f-73db-4004-897b-95b14099bf03\n")
                    tx.undo("boot")
                else:
                    tx.undo(timer)
                self.assertEqual(self.files, self.before)
                self.assertFalse(self.record.exists())


if __name__ == "__main__":
    unittest.main()
