"""Exercise managed Python checks in a disposable checkout."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ManagedLint(unittest.TestCase):
    def test_managed_python(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / ".venv").symlink_to(ROOT / ".venv")
        for name in ("infra", "pyproject.toml", ".gitignore"):
            shutil.copy(ROOT / name, root)
        for name in ("tools", "lab", "workstation", "tests", "files"):
            shutil.copytree(ROOT / name, root / name, symlinks=True)

        lib = root / "files/usr/local/lib"
        probe = lib / "nested/probe.py"
        probe.parent.mkdir()
        probe.write_text("count: int = 1\n")

        def lint():
            return subprocess.run(
                ["./infra", "lint"], cwd=root, capture_output=True, text=True
            )

        clean = lint()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        for script, source, rule in (
            (probe, "import os\n", "F401"),
            (lib / "r14s-7b.py", "import collections\n", "F401"),
            (probe, 'count = "bad"\n', "invalid-assignment"),
            (lib / "r14s-health.py", 'count: int = "bad"\n', "invalid-assignment"),
        ):
            with self.subTest(script=script.name, rule=rule):
                original = script.read_text()
                script.write_text(original + "\n" + source)
                result = lint()
                script.write_text(original)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(script.name, result.stderr)
                self.assertIn(rule, result.stderr)


if __name__ == "__main__":
    unittest.main()
