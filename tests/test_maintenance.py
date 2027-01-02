"""Check the maintenance package without running sudo, SSH or systemd."""

import ast
import base64
import contextlib
import io
import json
import os
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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

    def test_package(self):
        target = observe.revision("HEAD")
        data = maintenance.package(target)
        self.assertEqual(data["host"], "trashbox")
        drill = runpy.run_path(str(Path(__file__).resolve().parents[1] / "lab/drill"))
        guest = drill["monitoring_files"](target)["changes.py"]
        lab = ast.literal_eval(guest.removeprefix("DATA = "))
        for verify in (False, True):
            *argv, code = shlex.split(maintenance.build(data, "a" * 32, verify))
            self.assertEqual(argv, ["sudo", "--", "/usr/bin/python3", "-IBu", "-c"])
            syntax = ast.parse(code, feature_version=(3, 11))
            (encoded,) = [
                n.args[0]
                for n in ast.walk(syntax)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and n.func.attr == "b64decode"
            ]
            unpacked: maintenance.WirePackage = json.loads(
                zlib.decompress(
                    base64.b64decode(ast.literal_eval(encoded), validate=True)
                )
            )
            self.assertEqual(
                unpacked,
                {
                    **data,
                    "files": {p: list(row) for p, row in data["files"].items()},
                },
            )
            self.assertEqual(lab, {**unpacked, "host": "r14s-lab"})
            with (
                patch.object(os, "geteuid", return_value=0),
                patch("socket.gethostname", return_value="sandkasten"),
                self.assertRaisesRegex(RuntimeError, "Wrong user or host"),
            ):
                rollout.Rollout(unpacked)
        with patch.object(
            maintenance,
            "definition",
            return_value={**maintenance.definition(), "rollout": "0" * 64},
        ):
            with self.assertRaisesRegex(ValueError, "Unreviewed"):
                maintenance.package(target)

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
