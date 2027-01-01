"""Exercise the transfer using synthetic snapshots and mail."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import test_recovery

from lab.controller import sources
from workstation import replica


class Sources(unittest.TestCase):
    def test_latest_valid_copy(self):
        now = 200_000
        rows = {
            "old": ("", "mail", now - 300, ""),
            "new": ("", "mail", now - 120, ""),
            "full": ("", "full", now - 600, ""),
        }
        stamp = {"mail": now - 120, "full": now - 600}
        picks = sources.select_snapshots(rows, stamp, now)
        self.assertEqual(picks["mail"]["id"], "new")
        self.assertEqual(picks["full"]["id"], "full")
        for later in (now + 7200, now - 180):
            with self.assertRaises(RuntimeError):
                sources.select_snapshots(rows, stamp, later)
        rows["full"] = ("", "full", now - 60, "")
        with self.assertRaises(RuntimeError):
            sources.select_snapshots(rows, stamp, now)
        stamp["full"] = now - 60
        picks = sources.select_snapshots(rows, stamp, now)
        self.assertEqual(picks["mail"]["id"], "full")

    def test_unsafe_entries(self):
        for path, kind in (
            ("/etc/../shadow", "file"),
            ("/etc/key", "symlink"),
            ("/etc/socket", "socket"),
            ("/etc/double//slash", "file"),
        ):
            meta = {"/etc": {"type": "dir"}, path: {"type": kind}}
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                sources.selected("full", meta, ["/etc"])

    def test_restic_errors_are_private(self):
        result = subprocess.CompletedProcess([], 1, b"", b"private mail path")
        with (
            patch.object(subprocess, "run", return_value=result),
            self.assertRaises(RuntimeError) as err,
        ):
            sources.local(replica, "ls", "--json", "fixture")
        self.assertNotIn("private", str(err.exception))

    def test_transfer(self):
        fixture = test_recovery.Recovery()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.put(fixture.full, "/var/lib/r14s-backup/inventory/packages")
        fixture.guest.chmod(0o700)
        mtime_ns = 1_700_000_000_123_456_789
        os.utime(fixture.message, ns=(mtime_ns, mtime_ns))
        snapshots = {"mail": fixture.mail, "full": fixture.full}
        stamp = int(time.time()) - 10

        def restic(args, *, env, **kwargs):
            self.assertEqual(env["RESTIC_REPOSITORY"], str(replica.DEST))
            self.assertEqual(env["RESTIC_PASSWORD_FILE"], str(replica.PASSWORD))
            self.assertFalse(any(key.startswith("AWS_") for key in env))
            self.assertIn("--no-lock", args)
            if "ls" in args:
                root = snapshots[args[-1]]
                rows = []
                for item in root.rglob("*"):
                    attrs = item.lstat()
                    kind = (
                        "symlink"
                        if item.is_symlink()
                        else "dir"
                        if item.is_dir()
                        else "file"
                    )
                    rows.append(
                        json.dumps(
                            {
                                "path": "/" + str(item.relative_to(root)),
                                "type": kind,
                                "uid": 1000,
                                "gid": 1000,
                                "mode": attrs.st_mode,
                                "size": attrs.st_size,
                            }
                        )
                    )
                return subprocess.CompletedProcess(
                    args, 0, "\n".join(rows).encode(), b""
                )
            self.assertIn("--verify", args)
            root = snapshots[args[args.index("restore") + 1]]
            dest = Path(args[args.index("--target") + 1])
            for entry in args[args.index("--include") + 1 :: 2]:
                source, target = root / entry[1:], dest / entry[1:]
                target.parent.mkdir(parents=True, exist_ok=True)
                if source.is_dir():
                    shutil.copytree(source, target, symlinks=True)
                else:
                    shutil.copy2(source, target, follow_symlinks=False)
            return subprocess.CompletedProcess(args, 0, b"", b"")

        self.enterContext(patch.object(subprocess, "run", side_effect=restic))
        self.enterContext(
            patch.multiple(
                replica,
                private_dir=Mock(),
                check_local=Mock(),
                local=Mock(),
                private=Mock(
                    side_effect=[b"fake", json.dumps(dict.fromkeys(snapshots, stamp))]
                ),
                BINARY_SHA=replica.sha(b"fake"),
                snapshots=Mock(
                    return_value={key: ("", key, stamp, "") for key in snapshots}
                ),
            )
        )
        self.enterContext(patch.object(sources.recover, "PRIVATE_FILES", fixture.pins))

        media, info, _ = sources.package(fixture.guest)
        self.assertEqual(info["messages"], 1)
        self.assertEqual(info["inbox"], 1)
        self.assertEqual(info, sources.inventory(fixture.mail / sources.BOX[1:]))
        with tarfile.open(media) as archive:
            paths = archive.getnames()
            self.assertNotIn("full/etc/shadow", paths)
            self.assertNotIn("mail/var/lib/dovecot/sieve/default.svbin", paths)
            self.assertIn("mail/var/lib/dovecot/sieve/default.sieve", paths)
            self.assertFalse(any(path.startswith("full/home") for path in paths))
            item = archive.getmember("mail/home/bluew/Mail/Inbox/cur/123:2,S")
            self.assertEqual((item.uid, item.gid), (1000, 1000))
            self.assertEqual(item.pax_headers["mtime"], "1700000000.123456789")
            message = archive.extractfile(item)
            assert message is not None
            self.assertEqual(message.read(), b"latest")
            self.assertEqual(
                archive.getmember(
                    "full/etc/letsencrypt/live/r14s.ch/privkey.pem"
                ).linkname,
                "../../archive/r14s.ch/privkey1.pem",
            )

        fixture.message.write_text("edited")
        self.assertNotEqual(info, sources.inventory(fixture.mail / sources.BOX[1:]))
        os.link(fixture.message, fixture.mail / "link")
        with self.assertRaises(ValueError):
            sources.inventory(fixture.mail / sources.BOX[1:])


if __name__ == "__main__":
    unittest.main()
