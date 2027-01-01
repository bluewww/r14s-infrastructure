"""Exercise the lab plan with real Git commits and no guest credentials."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog
from tools.controller import observe, transaction, upgrade


class Plan(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(catalog, ROOT=root, FILES=root / "files"))
        observe.git("init", "-q")
        self.worker = catalog.FILES / catalog.WORKER[1:]
        self.worker.parent.mkdir(parents=True)
        self.worker.write_text('MANIFEST_SHA = "' + "0" * 64 + '"\n')
        self.report = catalog.FILES / upgrade.HEALTH[1:]
        self.report.write_text("count = 1\n")
        (catalog.FILES / catalog.BASE[1:]).touch()
        self.base = self.commit()

    def commit(self):
        for path, data in catalog.generated().items():
            path.write_bytes(data)
        observe.git("add", "-A")
        observe.git(
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "test",
        )
        return observe.revision("HEAD")

    def test_catalog_matches_git_and_disk(self):
        entries, _ = catalog.reviewed()
        self.assertEqual(entries, observe.read_tree(self.base))
        self.assertEqual(
            catalog.encoded(catalog.as_dict(entries)),
            (catalog.ROOT / "catalog.json").read_bytes(),
        )
        self.assertEqual(entries[upgrade.HEALTH].mode, "0644")
        for invalid in ("", "1" * 63, "X" * 64):
            with self.subTest(digest=invalid), self.assertRaises(ValueError):
                catalog.Entry("0644", invalid)

    def test_render_keeps_proposed_hashes(self):
        self.report.write_text("count = 2\n")
        proposed = catalog.inventory()
        rendered = catalog.render(proposed, self.worker.read_bytes())
        self.assertEqual(proposed, catalog.inventory())
        self.assertNotEqual(
            rendered[catalog.ROOT / "catalog.json"],
            (catalog.ROOT / "catalog.json").read_bytes(),
        )

    def test_committed_report(self):
        self.report.write_text("count = 2\n")
        expected = self.report.read_bytes()
        new = self.commit()
        self.report.write_text("count = 3\n")
        plan = upgrade.plan(self.base, new)
        self.assertEqual(plan[upgrade.HEALTH], expected)
        manifest = json.loads(plan[catalog.BASE])
        self.assertEqual(
            manifest["files"][upgrade.HEALTH]["sha256"],
            hashlib.sha256(expected).hexdigest(),
        )
        self.assertIn(
            hashlib.sha256(plan[catalog.BASE]).hexdigest().encode(),
            plan[catalog.WORKER],
        )

    def test_rehearsal_does_not_change_git(self):
        with self.assertRaisesRegex(ValueError, "Expected a reporting change"):
            upgrade.plan(self.base, self.base)
        plan = upgrade.plan(self.base, self.base, rehearsal=True)
        self.assertNotEqual(plan[upgrade.HEALTH], self.report.read_bytes())
        self.assertEqual(observe.git("status", "--porcelain"), b"")

    def test_reject_checker_logic_change(self):
        self.report.write_text("count = 2\n")
        with self.worker.open("a") as stream:
            stream.write("unreviewed = True\n")
        with self.assertRaises(ValueError):
            upgrade.plan(self.base, self.commit())

    def test_reject_extra_service(self):
        (self.report.parent / "another.py").write_text("new = True\n")
        with self.assertRaises(ValueError):
            upgrade.plan(self.base, self.commit())


class Guards(unittest.TestCase):
    def test_wrong_machine(self):
        with self.assertRaises(RuntimeError):
            transaction.rollback()
        with self.assertRaises(RuntimeError):
            transaction.deploy({}, {}, lambda: None)

    def test_probe_uses_metadata_and_content(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "example"
            path.write_bytes(b"private")
            path.chmod(0o644)
            hashes = {
                str(path): {
                    "mode": "0644",
                    "sha256": hashlib.sha256(b"private").hexdigest(),
                }
            }
            with patch.object(
                Path,
                "lstat",
                return_value=os.stat_result([0o100644, 0, 0, 1, 0, 0, 7, 0, 0, 0]),
            ):
                self.assertEqual(observe.probe(hashes, "", []), "=")
                path.write_bytes(b"edited")
                self.assertEqual(observe.probe(hashes, "", []), "D")
            path.chmod(0o600)
            self.assertEqual(observe.probe(hashes, "", []), "M")
            path.unlink()
            self.assertEqual(observe.probe(hashes, "", []), "?")


if __name__ == "__main__":
    unittest.main()
