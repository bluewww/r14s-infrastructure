"""Exercise release tags in a temporary Git repository with a simulated SSH peer."""

import contextlib
import datetime as dt
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog
from tools.controller import maintenance, observe, transport, versions


class Versions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch.multiple(catalog, ROOT=self.root, FILES=self.root / "files")
        )
        observe.git("init", "-q")
        observe.git("config", "user.name", "Fixture")
        observe.git("config", "user.email", "fixture@example.invalid")
        observe.git("config", "tag.gpgSign", "false")
        for name in maintenance.SCRIPTS:
            path = catalog.FILES / name[1:]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (catalog.FILES / catalog.WORKER[1:]).write_text(
            'MANIFEST_SHA = "' + "0" * 64 + '"\n'
        )
        self.day = dt.date(2027, 1, 1)
        self.first = self.commit("a")

    def commit(self, content):
        (catalog.FILES / "usr/local/lib/r14s-health.py").write_text(content)
        for path, data in catalog.generated().items():
            path.write_bytes(data)
        observe.git("add", "-A")
        observe.git("commit", "--allow-empty", "--no-gpg-sign", "-qm", "fixture")
        return observe.revision("HEAD")

    def test_versions(self):
        deploy = self.commit("a")
        one = versions.tag(deploy, self.first, self.day)
        self.assertEqual(one.tag, "v2027.01.01-1")
        self.assertEqual(versions.find(self.first), one)
        self.assertEqual(versions.find(self.commit("a")), one)
        self.assertEqual(versions.tag(deploy, self.first, dt.date(2027, 1, 2)), one)
        newer = self.commit("b")
        self.assertIsNone(versions.find(newer))
        two = versions.tag(newer, newer, self.day)
        self.assertEqual(two.tag, "v2027.01.01-2")
        final = self.commit("c")
        three = versions.tag(final, final, dt.date(2027, 1, 2))
        self.assertEqual(three.tag, "v2027.01.02-1")
        self.assertEqual(versions.releases(), [one, two, three])
        self.assertEqual(observe.revision(one.tag), deploy)
        with self.assertRaises(ValueError):
            versions.tag(final, self.first, self.day)

    def test_unknown_tags_and_ambiguous_release(self):
        observe.git("tag", "v1")
        observe.git("tag", "v2027.01.01.1")
        self.assertEqual(versions.releases(), [])
        versions.tag(self.first, self.first, self.day)
        observe.git(
            "tag",
            "-a",
            "v2027.01.01-2",
            "-m",
            f"duplicate\n\nConfiguration: {self.first}",
        )
        with self.assertRaisesRegex(ValueError, "Multiple release tags"):
            versions.find(self.first)

    def test_two_digit_release_number(self):
        observe.git(
            "tag", "-a", "v2027.01.01-9", "-m", f"prior\n\nConfiguration: {self.first}"
        )
        new = self.commit("changed")
        tenth = versions.tag(new, new, self.day)
        self.assertEqual(tenth.tag, "v2027.01.01-10")
        self.assertEqual(versions.releases()[-1], tenth)

    def test_invalid_annotation(self):
        other = self.commit("changed")
        observe.git(
            "tag",
            "-a",
            "v2027.01.01-1",
            other,
            "-m",
            f"wrong\n\nConfiguration: {self.first}",
        )
        with self.assertRaisesRegex(ValueError, "mismatch"):
            versions.releases()

    def test_rollback_and_drift(self):
        release = versions.tag(self.first, self.first, self.day)
        hashes = [
            catalog.digest(catalog.FILES / name[1:])
            for name in sorted(maintenance.SCRIPTS)
        ]
        second = self.commit("new")
        versions.tag(second, second, self.day)
        run = subprocess.run

        def fake(argv, **kwargs):
            if argv[0] == "git":
                return run(argv, **kwargs)
            self.assertEqual(
                argv, transport.session(versions.PROBE, *sorted(maintenance.SCRIPTS))
            )
            self.assertNotIn("sudo", argv[-1])
            return subprocess.CompletedProcess(
                argv, 0, ("\n".join(hashes) + "\n").encode()
            )

        with patch.object(subprocess, "run", fake):
            self.assertEqual(versions.live(), release)
            hashes[-1] = "1" * 64
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(versions.show(True, False), 1)
            hashes.pop()
            with self.assertRaisesRegex(ValueError, "SSH"):
                versions.live()

    def test_pending(self):
        with patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 3, b"")
        ):
            with self.assertRaisesRegex(ValueError, "Rollback timer"):
                versions.live()


if __name__ == "__main__":
    unittest.main()
