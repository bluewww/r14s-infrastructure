"""Inspect deployment commands as data in a private checkout with no remote."""

import ast
import contextlib
import io
import base64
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
from tools import catalog
from tools.controller import deploy, maintenance, observe, release, upgrade
from tools.deployment import rollout

TOKEN = "a" * 32


def unpack(command):
    *argv, source = shlex.split(command)
    if argv != ["sudo", "--", "/usr/bin/python3", "-IBu", "-c"]:
        raise ValueError("Unexpected deployment command")
    program = ast.parse(source, feature_version=(3, 11))
    (packed,) = [
        ast.literal_eval(node.args[0])
        for node in ast.walk(program)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "b64decode"
    ]
    return json.loads(zlib.decompress(base64.b64decode(packed, validate=True)))


class ReleaseCheckout(unittest.TestCase):
    def checkout(self, revision: str) -> None:
        self.project = catalog.ROOT
        objects = observe.git("rev-parse", "--git-path", "objects").decode().strip()
        objects = (catalog.ROOT / objects).resolve()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(catalog, ROOT=root, FILES=root / "files"))
        observe.git("init", "-q")
        info = root / ".git/objects/info"
        info.mkdir(exist_ok=True)
        (info / "alternates").write_text(f"{objects}\n")
        observe.git("checkout", "-q", "--detach", revision)

    def commit(self):
        observe.git("add", "-A")
        observe.git(
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "package",
        )

    def refresh(self):
        for path, data in catalog.generated().items():
            path.write_bytes(data)
        self.commit()


class MaintenancePackaging(ReleaseCheckout):
    def setUp(self):
        self.checkout(observe.revision("HEAD"))
        pin = maintenance.definition()
        observe.git(
            "restore",
            "--source",
            pin["revision"],
            "--staged",
            "--worktree",
            "--",
            "files",
            "catalog.json",
        )
        if observe.git("status", "--porcelain"):
            self.commit()

    def test_package(self):
        data = maintenance.prepare()
        self.assertEqual(data["host"], "trashbox")
        drill = runpy.run_path(str(self.project / "lab/drill"))
        guest = drill["upgrade_files"](data["base"], observe.revision("HEAD"))[
            "changes.py"
        ]
        lab = ast.literal_eval(guest.removeprefix("DATA = "))
        for verify in (False, True):
            unpacked: maintenance.WirePackage = unpack(
                maintenance.build(data, TOKEN, verify)
            )
            self.assertEqual(
                unpacked,
                {**data, "files": {p: list(row) for p, row in data["files"].items()}},
            )
            self.assertEqual(lab, {**unpacked, "host": "r14s-lab"})
            with (
                patch.object(os, "geteuid", return_value=0),
                patch("socket.gethostname", return_value="sandkasten"),
                self.assertRaisesRegex(RuntimeError, "Wrong user or host"),
            ):
                rollout.Rollout(unpacked)

    def test_unreviewed_helper(self):
        path = catalog.ROOT / "tools/deployment/rollout.py"
        path.write_bytes(path.read_bytes() + b"\n")
        self.commit()
        with self.assertRaisesRegex(ValueError, "Unreviewed"):
            maintenance.prepare()

    def test_unapproved_script(self):
        script = catalog.FILES / upgrade.HEALTH[1:]
        script.write_bytes(script.read_bytes() + b"\n")
        self.refresh()
        with self.assertRaisesRegex(ValueError, "Managed files differ"):
            maintenance.prepare()
        drill = runpy.run_path(str(self.project / "lab/drill"))
        with self.assertRaisesRegex(ValueError, "Managed files differ"):
            drill["upgrade_files"](
                maintenance.definition()["base"], observe.revision("HEAD")
            )


class Packaging(ReleaseCheckout):
    def setUp(self):
        definition = (catalog.ROOT / release.DEFINITION).read_bytes()
        self.report = release.parse(definition)
        for rev in (self.report.audited, self.report.approved, self.report.rollback):
            try:
                observe.revision(rev)
            except subprocess.CalledProcessError:
                self.fail(f"Missing {rev}. Run packaging checks with full Git history.")
        self.checkout(self.report.approved)
        self.definition = catalog.ROOT / release.DEFINITION
        self.definition.parent.mkdir(exist_ok=True)
        self.definition.write_bytes(definition)
        self.sources = {
            name: Path("tools/deployment") / name for name in self.report.helpers
        }
        self.sources["transaction.py"] = Path("tools/controller/transaction.py")
        for path in self.sources.values():
            (catalog.ROOT / path).parent.mkdir(parents=True, exist_ok=True)
            (catalog.ROOT / path).write_bytes((self.project / path).read_bytes())
        self.commit()

    def test_unreviewed_sources(self):
        for name in self.report.helpers:
            with self.subTest(helper=name):
                path = catalog.ROOT / self.sources[name]
                source = path.read_bytes()
                path.write_bytes(source + b"\n")
                self.commit()
                with self.assertRaisesRegex(RuntimeError, name):
                    deploy.prepare()
                path.write_bytes(source)

    def test_rollback_digest(self):
        data = json.loads(self.definition.read_bytes())
        data["helpers"]["transaction.py"] = self.report.controller_sha256
        self.definition.write_bytes(catalog.encoded(data))
        self.commit()
        with self.assertRaisesRegex(RuntimeError, "transaction.py"):
            deploy.prepare()
        drill = runpy.run_path(str(self.project / "lab/drill"))
        with self.assertRaisesRegex(RuntimeError, "transaction.py"):
            drill["upgrade_files"](self.report.audited, observe.revision("HEAD"))

    def test_guest_helpers(self):
        drill = runpy.run_path(str(self.project / "lab/drill"))
        update = drill["upgrade_files"](self.report.audited, observe.revision("HEAD"))
        install = drill["guest_files"]({}, update)
        with tempfile.TemporaryDirectory() as guest:
            subprocess.run(
                ["bash", "-eu"], input=install, text=True, cwd=guest, check=True
            )
            for name, pin in self.report.helpers.items():
                self.assertEqual(catalog.digest(Path(guest) / name), pin)

    def test_package_matches_approved_files(self):
        candidate = {
            name: observe.git("show", self.report.approved + ":files" + name)
            for name in self.report.paths
        }
        originals = {
            name: observe.git("show", self.report.audited + ":files" + name)
            for name in candidate
        }
        engine = observe.git("show", self.report.rollback + ":tools/transaction.py")
        package = deploy.prepare()
        for client, verify in ((False, False), (True, False), (False, True)):
            with self.subTest(client_test=client, verify_only=verify):
                data = unpack(deploy.build(package, TOKEN, client, verify_only=verify))
                self.assertIs(data["client_test"], client)
                self.assertIs(data["verify_only"], verify)
                self.assertEqual(data["revision"], self.report.approved)
                for key, image in (("before", originals), ("after", candidate)):
                    self.assertEqual(
                        {k: v.encode() for k, v in data[key].items()}, image
                    )
                mail = "aliascheck.py" if client else "localmail.py"
                self.assertEqual(
                    data["mail"].encode(),
                    (self.project / self.sources[mail]).read_bytes(),
                )
                self.assertEqual(
                    data["server"].encode(),
                    (self.project / self.sources["live.py"]).read_bytes(),
                )
                self.assertEqual(
                    data["engine"].encode(), engine, "Rollback helper changed"
                )

    def test_offline_command(self):
        main = runpy.run_path(str(self.project / "infra"))["main"]
        out = io.StringIO()
        with (
            patch.object(deploy.transport, "preflight", side_effect=AssertionError),
            patch.object(deploy.transport, "launch", side_effect=AssertionError),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(main(["release-check"]), 0)
            self.assertIn(self.report.approved[:12], out.getvalue())
            self.assertIn(self.report.rollback[:12], out.getvalue())
            (catalog.ROOT / "dirty").touch()
            with self.assertRaisesRegex(SystemExit, "clean checkout"):
                main(["release-check"])

    def test_clean_unapproved_report(self):
        report = catalog.FILES / upgrade.HEALTH[1:]
        report.write_bytes(report.read_bytes() + b"\n")
        self.refresh()
        with self.assertRaisesRegex(RuntimeError, "reviewed report"):
            deploy.prepare()

    def approve_head(self):
        data = json.loads(self.definition.read_bytes())
        data["approved"] = observe.revision("HEAD")
        self.definition.write_bytes(catalog.encoded(data))
        self.commit()

    def test_release_with_extra_file(self):
        (catalog.FILES / "etc/extra.conf").touch()
        self.refresh()
        self.approve_head()
        with self.assertRaisesRegex(ValueError, "Only the health report"):
            deploy.prepare()

    def test_release_with_checker_edit(self):
        with (catalog.FILES / catalog.WORKER[1:]).open("a") as checker:
            checker.write("raise RuntimeError()\n")
        self.refresh()
        self.approve_head()
        with self.assertRaisesRegex(ValueError, "checker changed"):
            deploy.prepare()


if __name__ == "__main__":
    unittest.main()
