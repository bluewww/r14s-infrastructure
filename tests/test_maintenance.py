"""Check the maintenance package without running sudo, SSH or systemd."""

import contextlib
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
from tools.controller import maintenance, observe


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
            ssh.return_value.returncode = 1
            with self.assertRaisesRegex(RuntimeError, "timer shutdown"):
                maintenance.check_timer()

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
