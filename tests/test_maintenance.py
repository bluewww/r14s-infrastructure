"""Check the maintenance package without running sudo, SSH or systemd."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog
from tools.controller import maintenance, observe
from tools.deployment import rollout


class Maintenance(unittest.TestCase):
    def test_invalid_definition(self):
        pin = maintenance.definition()
        for change in (
            {"extra": "unexpected"},
            {"base": "HEAD"},
            {"revision": "G" * 40},
            {"rollout": None},
            {"rollout": "0" * 63},
            {"history": "x" * 64},
        ):
            raw = json.dumps({**pin, **change}).encode()
            with (
                self.subTest(change=change),
                patch.object(observe, "git", return_value=raw),
                patch.object(observe, "revision", side_effect=lambda ref: ref),
                self.assertRaises(ValueError),
            ):
                maintenance.definition()

    def test_timer_check_requires_positive_ssh_result(self):
        with (
            patch.object(subprocess, "run") as ssh,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ssh.return_value.returncode = 0
            maintenance.check_timer()
            self.assertIn("r14s-9e-*.timer", ssh.call_args.args[0][-1])
            self.assertIn("r14s-scripts-*.timer", ssh.call_args.args[0][-1])
            ssh.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "timer shutdown"):
                maintenance.check_timer()

    def test_script_scope(self):
        current = catalog.Entry("0644", "1" * 64)
        revised = catalog.Entry("0644", "2" * 64)
        mail = "/etc/postfix/main.cf"
        worker = "/usr/local/lib/r14s-7b.py"
        old = dict.fromkeys(maintenance.SCRIPTS | {mail}, current)
        new = {**dict.fromkeys(maintenance.SCRIPTS, revised), mail: current}
        maintenance.script_changes(old, new)
        for changed in (
            {**new, mail: revised},
            {**new, worker: current},
            {**new, worker: catalog.Entry("0755", revised.sha256)},
            {**new, "/etc/extra": revised},
            {p: entry for p, entry in new.items() if p != worker},
        ):
            with self.assertRaisesRegex(ValueError, "six monitoring scripts"):
                maintenance.script_changes(old, changed)

    def test_prior_rollback_program(self):
        old = maintenance.package("999bd55a60bdc3b6bd6abc20ac0d8e34abaae8d0")
        original = rollout.module("previous", old["engine"])
        tx = rollout.module("transaction", old["tx"])
        with (
            patch.object(tx, "guard"),
            patch.object(original, "module", return_value=tx),
            patch.object(rollout, "module", return_value=tx),
        ):
            wire = maintenance.wire_package(old)
            script = original.Rollout(wire).script
            engine = rollout.Rollout({**wire, "base": maintenance.definition()["base"]})
        self.assertEqual(engine.base, old["revision"])
        self.assertEqual(hashlib.sha256(script).hexdigest(), rollout.PREVIOUS_SHA)
        self.assertNotEqual(rollout.SCRIPT, original.SCRIPT)
        self.assertNotEqual(rollout.STATE, original.STATE)
        self.assertNotEqual(rollout.BOOT, original.BOOT)
        before = dict.fromkeys(tx.FILES, b"old")
        after = dict.fromkeys(tx.FILES, b"new")
        receipt = tx.Confirmed(tx.Release(old["base"], before, after), "boot")
        confirmed = old["revision"].encode()
        for record, state, helper, valid in (
            (receipt, confirmed, script, True),
            (None, confirmed, script, False),
            (receipt, None, script, False),
            (receipt, b"pending", script, False),
            (receipt, confirmed, None, False),
            (receipt, confirmed, script + b" ", False),
        ):
            with (
                patch.object(tx, "read_record", return_value=record),
                patch.object(rollout, "read", side_effect=[state, helper]),
            ):
                if valid:
                    engine._prior_release()
                else:
                    with self.assertRaises(RuntimeError):
                        engine._prior_release()

    def test_retired_file_reappears(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "retired"
            self.assertEqual(observe.probe({str(path): None}, "", None), "=")
            path.symlink_to("missing")
            self.assertEqual(observe.probe({str(path): None}, "", None), "M")

    def test_status_needs_confirmed_receipt(self):
        revision = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            path.write_text(revision)
            path.chmod(0o600)
            info = list(path.lstat())
            info[4:6] = [0, 0]
            with (
                patch.object(observe, "Path", return_value=path),
                patch.object(
                    path.__class__, "lstat", return_value=os.stat_result(info)
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    observe.maintenance_state(revision, {"path": None}, True),
                    {"path": None},
                )
                for pin, previous in ((revision, False), ("b" * 40, True)):
                    with self.assertRaises(ValueError):
                        observe.maintenance_state(pin, {}, previous)
                path.write_text("pending")
                with self.assertRaises(ValueError):
                    observe.maintenance_state(revision, {}, True)


if __name__ == "__main__":
    unittest.main()
