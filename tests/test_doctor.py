"""Diagnose offline setup problems in disposable checkouts."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Doctor(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("infra", "requirements.txt", "requirements-dev.txt"):
            shutil.copy(ROOT / name, self.root)
        shutil.copytree(ROOT / "tools", self.root / "tools")
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)

    def doctor(self):
        return subprocess.run(
            [self.root / "infra", "doctor"],
            cwd=self.root.parent,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.root)},
            capture_output=True,
            text=True,
        )

    def test_missing_environment_and_history(self):
        result = self.doctor()
        self.assertEqual(result.returncode, 1)
        self.assertIn(".venv", result.stderr)
        self.assertIn("Git history", result.stderr)
        self.assertIn("docs/verification.md", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((self.root / ".venv").exists())

    def test_wrong_package_pin(self):
        binaries = self.root / ".venv/bin"
        binaries.mkdir(parents=True)
        (binaries / "python").symlink_to(sys.executable)
        (self.root / "requirements-dev.txt").write_text("ruff==0.0.0\n")
        result = self.doctor()
        self.assertEqual(result.returncode, 1)
        self.assertIn("ruff==0.0.0", result.stderr)
        self.assertIn("requirements-dev.txt", result.stderr)


if __name__ == "__main__":
    unittest.main()
