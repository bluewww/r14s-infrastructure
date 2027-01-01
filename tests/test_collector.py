"""Exercise the package checks with a synthetic Debian package inventory."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

LIB = Path(__file__).resolve().parents[1] / "files/usr/local/lib"
collector = runpy.run_path(str(LIB / "r14s-health.py"))
scope = collector["integrity"].__globals__


class Collector(unittest.TestCase):
    def test_certificate_expiry_from_restored_files(self):
        def command(*args):
            if args[0] == "systemctl":
                return ""
            self.assertEqual(
                args[-1], f"/etc/letsencrypt/live/{next(domains)}/fullchain.pem"
            )
            return "notAfter=Dec 31 00:00:00 2040 GMT"

        domains = iter(("r14s.ch", "mail.r14s.ch", "mta-sts.r14s.ch"))
        fs = SimpleNamespace(
            f_blocks=1000, f_bfree=151, f_bavail=151, f_files=0, f_frsize=4096
        )
        with patch.dict(scope, run=command), patch("os.statvfs", return_value=fs):
            report = collector["host"]()
        self.assertEqual(report["disk_percent"], 84)
        self.assertEqual(report["inode_percent"], 0)
        for key in ("days_web", "days_mail", "days_sts"):
            self.assertGreater(report[key], 0)

    def test_permission_errors_are_not_mismatches(self):
        for error, expected, changed in (
            ("debsums: permission denied", 1, []),
            (
                "debsums: changed file /bin/test (from coreutils package)",
                2,
                ["coreutils"],
            ),
        ):
            with patch.dict(scope, command=lambda *a, **kw: (error, 2)):
                result = collector["scan_packages"]({"coreutils": "1"})
            self.assertEqual(result["code"], expected)
            self.assertEqual(result["changed"], changed)

    def test_kernel_results_must_match_this_boot(self):
        def command(*args, **kwargs):
            if args[0] == "/usr/bin/dpkg-query":
                return "installed\tlinux-image-1\t1\ninstalled\tpostfix\t1", 0
            if args[0] == "systemctl":
                return (
                    "Result=success\nExecMainStatus=0\n"
                    "ExecMainStartTimestampMonotonic=10\nExecMainExitTimestampMonotonic=20",
                    0,
                )
            self.assertIn(
                args,
                (("/usr/bin/debsums", "-l"), ("/usr/bin/debsums", "-s", "postfix")),
            )
            return "", 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            boot = root / "boot_id"
            boot.write_text("current")
            (root / "linux-image-1.md5sums").write_bytes(
                b"lib/modules/1\nboot/vmlinuz-1"
            )
            paths = {
                "/var/lib/dpkg/info": root,
                "/proc/sys/kernel/random/boot_id": boot,
            }
            with patch.dict(
                scope,
                Path=lambda name: paths.get(name, Path(name)),
                ROOT_VIEW=root,
                STATE=root,
                command=command,
            ):
                stamp = collector["fingerprint"]({"linux-image-1": "1"}, True)
                now = collector["NOW"]
                record = root / "result.json"
                record.touch(mode=0o600)
                record.write_text(
                    json.dumps(
                        {
                            "inventory": stamp,
                            "code": 2,
                            "changed": ["linux-image-1"],
                            "checked": now,
                            "reported": now,
                            "monotonic": 15,
                            "boot": "current",
                        }
                    )
                )
                result = collector["integrity"]()
                self.assertEqual(result["integrity_code"], 2)
                self.assertEqual(result["changed_names"], ["linux-image-1"])
                boot.write_text("after-reboot")
                result = collector["integrity"]()
                self.assertEqual(result["integrity_code"], 1)
                self.assertEqual(result["changed_names"], [])


if __name__ == "__main__":
    unittest.main()
