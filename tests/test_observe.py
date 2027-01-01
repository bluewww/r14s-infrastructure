"""Use temporary Git commits and an offline SSH stand-in."""

import contextlib
import io
import json
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog
from tools.controller import observe, release


class Comparison(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((catalog.ROOT / release.DEFINITION).read_bytes())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.files = self.root / "files"
        self.enterContext(patch.multiple(catalog, ROOT=self.root, FILES=self.files))
        observe.git("init", "-q")
        for name in (catalog.BASE, catalog.WORKER, observe.ZONE):
            p = self.files / name[1:]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
        (self.files / catalog.WORKER[1:]).write_text(
            'MANIFEST_SHA = "'
            + "0" * 64
            + '"\nraise RuntimeError("never execute Git code")\n'
        )
        self.zone = self.files / observe.ZONE[1:]
        self.zone.write_text('<zone><service name="ssh"/></zone>\n')
        self.commit()
        base = observe.revision("HEAD")
        self.data.update(audited=base, approved=base, rollback=base)
        self.definition = self.root / release.DEFINITION
        self.definition.parent.mkdir()
        self.definition.write_bytes(catalog.encoded(self.data))
        self.commit()

    def commit(self, refresh=True):
        if refresh:
            for path, data in catalog.generated().items():
                path.write_bytes(data)
        observe.git("add", "-A")
        observe.git(
            "-c",
            "user.name=Example",
            "-c",
            "user.email=example@example.test",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "fixture",
        )

    def call(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = observe.main(list(args))
        return rc, out.getvalue()

    def test_managed_paths(self):
        for name in (
            "etc/example copy.conf",
            "etc/example.key",
            "etc/aliases",
            "etc/postfix/virtual",
            "etc/letsencrypt/live/example/cert",
            "home/user/.ssh/config",
            "etc/apt/apt.conf.d/52unattended-upgrades-local",
        ):
            with self.subTest(name=name):
                path = self.files / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture")
                with self.assertRaises(ValueError):
                    catalog.generated()
                observe.git("add", "-f", "--", "files/" + name)
                tree = observe.git("write-tree").decode().strip()
                with self.assertRaisesRegex(ValueError, "managed path"):
                    observe.read_tree(tree)
                path.unlink()
                observe.git("add", "-u")

    def test_linked_tree(self):
        moved = self.files.rename(self.root / "moved")
        self.files.symlink_to(moved)
        with self.assertRaises(ValueError):
            catalog.inventory()

    def test_git_preview(self):
        self.zone.write_text('<zone><service name="imap"/></zone>\n')
        rc, summary = self.call("status")
        self.assertEqual(rc, 0)
        self.assertIn("Planned changes 0", summary)
        self.commit()
        rc, text = self.call("diff")
        self.assertEqual(rc, 0)
        self.assertIn("Planned changes 3", text)
        self.assertIn('-<zone><service name="ssh"/></zone>', text)
        self.assertIn('+<zone><service name="imap"/></zone>', text)
        with patch.object(observe, "production", side_effect=AssertionError):
            self.assertEqual(
                self.call("status", "--production", "--base", "HEAD")[0], 2
            )
        self.zone.write_text("unreviewed")
        self.commit(False)
        self.assertEqual(self.call("diff")[0], 2)

    def test_ssh_protocol_offline(self):
        original = subprocess.Popen

        payload = "ignored private data\nR14S =D~==\n"

        def fake(argv, **kw):
            if argv[0] == "git":
                return original(argv, **kw)
            self.assertEqual(argv[-2], "bluew@r14s.ch")
            code = shlex.split(argv[-1])[-1]
            compile(code, "<probe>", "exec")
            return original(["printf", "%s", payload], **kw)

        with patch.object(subprocess, "Popen", fake), patch.object(
            sys.stdin, "isatty", return_value=True
        ):
            rc, text = self.call("status", "--production")
            self.zone.write_text('<zone><service name="imap"/></zone>\n')
            self.commit()
            self.data["approved"] = observe.revision("HEAD")
            self.definition.write_bytes(catalog.encoded(self.data))
            self.commit()
            payload = "RELEASE " + self.data["approved"] + "\nR14S =====\n"
            ok, summary = self.call("status", "--production")
            self.assertEqual(ok, 0)
            self.assertIn("Planned changes 0", summary)
            payload = "R14S ~=D\n"
            self.assertEqual(self.call("status", "--production")[0], 2)
        self.assertEqual(rc, 1)
        self.assertIn("5 paths. Differences found 1", text)
        self.assertNotIn("private data", text)

    def test_committed_definition(self):
        self.definition.write_bytes(b"{}")
        self.assertEqual(self.call("status")[0], 0)
        self.commit()
        self.assertEqual(self.call("status")[0], 2)

    def test_zone(self):
        self.assertEqual(
            observe.services(
                b'<zone><short>A</short><service name="smtp"/><service name="imap"/></zone>'
            ),
            ["imap", "smtp"],
        )
        for directive in ("forward", "rule", "port"):
            self.assertIsNone(
                observe.services(f'<zone><service name="ssh"/><{directive}/></zone>')
            )


if __name__ == "__main__":
    unittest.main()
