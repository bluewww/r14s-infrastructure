"""Exercise the package checks with a synthetic Debian package inventory."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

LIB = Path(__file__).resolve().parents[1] / "files/usr/local/lib"
collector = runpy.run_path(str(LIB / "r14s-health.py"))
scope = collector["integrity"].__globals__


class Collector(unittest.TestCase):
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
