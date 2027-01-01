"""Inspect deployment commands as data in a private checkout with no remote."""

import ast
import base64
import json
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
from lab import upgrade
from tools import catalog, deploy, observe

ROLLBACK_REVISION = "f392092bff1a5b30cb630205163309bd89748d72"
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


class Packaging(unittest.TestCase):
    def setUp(self):
        self.tools = catalog.ROOT / "tools"
        objects = observe.git("rev-parse", "--git-path", "objects").decode().strip()
        objects = (catalog.ROOT / objects).resolve()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(catalog, ROOT=root, FILES=root / "files"))
        observe.git("init", "-q")
        info = root / ".git/objects/info"
        info.mkdir(exist_ok=True)
        (info / "alternates").write_text(f"{objects}\n")
        for rev in (observe.AUDITED, observe.RELEASE, ROLLBACK_REVISION):
            try:
                observe.revision(rev)
            except subprocess.CalledProcessError:
                self.fail(f"Missing {rev}. Run packaging checks with full Git history.")
        observe.git("checkout", "-q", "--detach", observe.RELEASE)
        for name in ("transaction.py", "live.py", "localmail.py", "aliascheck.py"):
            (root / "tools" / name).write_bytes((self.tools / name).read_bytes())
        self.commit()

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

    def test_controller_transaction_source(self):
        self.assertEqual(
            observe.git("rev-parse", "HEAD:tools/transaction.py").decode().strip(),
            "f43386124ebcecc8b7260f0018eb6fe6d48d9de0",
            "Review controller changes against the pinned rollback helper",
        )

    def test_guest_rollback_helper(self):
        drill = runpy.run_path(str(self.tools.parent / "lab/drill"))
        candidate = upgrade.plan(observe.AUDITED, observe.RELEASE)
        install = drill["guest_files"]({}, candidate, observe.AUDITED)
        with tempfile.TemporaryDirectory() as guest:
            subprocess.run(
                ["bash", "-eu"], input=install, text=True, cwd=guest, check=True
            )
            self.assertEqual(
                (Path(guest) / "transaction.py").read_bytes(),
                observe.git("show", ROLLBACK_REVISION + ":tools/transaction.py"),
            )

    def test_release_matches_rehearsal(self):
        candidate = upgrade.plan(observe.AUDITED, observe.revision("HEAD"))
        originals = {
            name: observe.git("show", observe.AUDITED + ":files" + name)
            for name in candidate
        }
        engine = observe.git("show", ROLLBACK_REVISION + ":tools/transaction.py")
        for client, verify in ((False, False), (True, False), (False, True)):
            with self.subTest(client_test=client, verify_only=verify):
                data = unpack(deploy.build(TOKEN, client, verify_only=verify))
                self.assertIs(data["client_test"], client)
                self.assertIs(data["verify_only"], verify)
                self.assertEqual(data["revision"], observe.RELEASE)
                for key, image in (("before", originals), ("after", candidate)):
                    self.assertEqual(
                        {k: v.encode() for k, v in data[key].items()}, image
                    )
                mail = "aliascheck.py" if client else "localmail.py"
                self.assertEqual(
                    data["mail"].encode(), (self.tools / mail).read_bytes()
                )
                self.assertEqual(
                    data["server"].encode(), (self.tools / "live.py").read_bytes()
                )
                self.assertEqual(
                    data["engine"].encode(), engine, "Rollback helper changed"
                )

    def test_dirty_checkout(self):
        (catalog.ROOT / "untracked").touch()
        with self.assertRaises(RuntimeError):
            deploy.build(TOKEN)

    def test_clean_unapproved_report(self):
        report = catalog.FILES / upgrade.HEALTH[1:]
        report.write_bytes(report.read_bytes() + b"\n")
        self.refresh()
        with self.assertRaisesRegex(RuntimeError, "reviewed report"):
            deploy.build(TOKEN)

    def refresh(self):
        for path, data in catalog.generated().items():
            path.write_bytes(data)
        self.commit()

    def test_release_with_extra_file(self):
        (catalog.FILES / "etc/extra.conf").touch()
        self.refresh()
        with (
            patch.object(observe, "RELEASE", observe.revision("HEAD")),
            self.assertRaisesRegex(RuntimeError, "Unexpected production file list"),
        ):
            deploy.build(TOKEN)


if __name__ == "__main__":
    unittest.main()
