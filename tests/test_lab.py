"""Check the guest boundary with empty local images and mock host identity."""

import runpy
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lab.controller import vm
from tools import catalog, recover
from tools.controller import observe


class Guest(unittest.TestCase):
    def test_recovery_archive(self):
        drill = runpy.run_path(str(ROOT / "lab/drill"))
        for revision in ("HEAD", observe.reporting().audited):
            with self.subTest(revision=revision), tempfile.TemporaryDirectory() as tmp:
                disk = Path(tmp) / "disk"
                with patch.object(vm, "run"):
                    drill["provision"](disk, revision)
                with tarfile.open(disk.with_name("checkout.tar")) as archive:
                    paths = {entry.name for entry in archive if entry.isfile()}
                self.assertEqual(
                    {
                        p
                        for p in paths
                        if p.startswith(("tools/", "workstation/", "lab/"))
                    },
                    {"tools/catalog.py", "tools/recover.py", "lab/base/negative.py"},
                )
                self.assertTrue(
                    {"recover", "catalog.json", "playbooks/preview.yml"} <= paths
                )

    def test_monitoring_scope(self):
        drill = runpy.run_path(str(ROOT / "lab/drill"))
        smtp = "/etc/postfix/main.cf"
        timer = "/etc/systemd/system/bluew-disk-check.timer"
        original = catalog.Entry("0644", "1" * 64)
        revised = catalog.Entry("0644", "2" * 64)
        old = dict.fromkeys(drill["UPDATED"] | drill["RETIRED"] | {smtp}, original)
        new = {**dict.fromkeys(drill["UPDATED"], revised), smtp: original}

        def package(candidate):
            with (
                patch.object(observe, "read_tree", side_effect=[old, candidate]),
                patch.object(observe, "git", return_value=b""),
            ):
                return drill["monitoring_files"]("old", "new")

        self.assertIn("monitoring.py", package(new))
        for other in (
            {p: e for p, e in new.items() if p != smtp},
            {**new, smtp: catalog.Entry("0644", "0" * 64)},
            {**new, "/etc/extra": old[smtp]},
            {**new, timer: old[timer]},
        ):
            with self.assertRaisesRegex(RuntimeError, "only the monitoring changes"):
                package(other)

    def test_refuse_wrong_host(self):
        with (
            patch.object(recover.os, "geteuid", return_value=0),
            patch.object(recover.socket, "gethostname", return_value="mail.example"),
            self.assertRaisesRegex(ValueError, "Wrong host"),
        ):
            recover.guard()

    def test_both_guests_require_offline_console(self):
        for host in ("r14s-lab", "r14s-rebuild"):
            with (
                self.subTest(host=host),
                patch.object(recover.socket, "gethostname", return_value=host),
                patch.object(recover.os, "geteuid", return_value=0),
                patch.object(recover.os, "listdir", return_value=["lo", "ens3"]),
                self.assertRaisesRegex(ValueError, "Remove all virtual NICs"),
            ):
                recover.guard()

    @unittest.skipUnless(Path("/usr/bin/qemu-img").is_file(), "requires qemu-img")
    def test_reject_backing_file_and_modified_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            lab = Path(d)
            disk = lab / "checkpoint.qcow2"
            record = lab / "checkpoint.sha256"
            with patch.multiple(vm, LAB=lab, BASE=disk):
                vm.image("create", "-q", "-f", "qcow2", disk, "24G")
                disk.chmod(0o400)
                record.write_text("0" * 64 + "  checkpoint.qcow2\n")
                record.chmod(0o600)
                with self.assertRaisesRegex(RuntimeError, "checksum"):
                    vm.checkpoint()
                record.write_text(f"{vm.digest(disk)}  checkpoint.qcow2\n")
                vm.checkpoint()
                disk.rename(lab / "parent")
                vm.image(
                    "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "parent", disk
                )
                disk.chmod(0o400)
                record.write_text(f"{vm.digest(disk)}  checkpoint.qcow2\n")
                with self.assertRaisesRegex(RuntimeError, "standalone"):
                    vm.checkpoint()


if __name__ == "__main__":
    unittest.main()
