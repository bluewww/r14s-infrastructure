"""Exercise both check modes with synthetic command output."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Verbose(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = self.root / ".venv/bin"
        self.bin.mkdir(parents=True)
        (self.root / "tests").mkdir()
        for name in ("infra", "tests/check"):
            shutil.copy(ROOT / name, self.root / name)

        for name in ("python3", "shellcheck", "git", "ty"):
            (self.bin / name).symlink_to("/usr/bin/true")
        self.stub("ruff", "echo 'lint detail' >&2")
        self.playbook("echo 'preview detail'")

    def playbook(self, command):
        self.stub(
            "ansible-playbook",
            f"""case "$1" in
            -i|-e) echo 'private Remote execution is disabled'; exit 1 ;;
            --check) echo 'private Requires the offline guest console'; exit 1 ;;
            *) {command} ;;
        esac""",
        )

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o700)

    def cli(self, *args, **env):
        return subprocess.run(
            ["./infra", *args],
            cwd=self.root,
            env={"PATH": f"{self.bin}:/usr/bin:/bin", **env},
            text=True,
            capture_output=True,
        )

    def test_success(self):
        for command in ("lint", "check"):
            with self.subTest(command=command):
                quiet = self.cli(command)
                verbose = self.cli(command, "--verbose")
                self.assertEqual(quiet.returncode, 0, quiet.stderr)
                self.assertEqual(verbose.returncode, 0, verbose.stderr)
                self.assertIn("PASS  Ruff", quiet.stdout)
                self.assertNotIn("detail", quiet.stdout)
                self.assertIn("lint detail", verbose.stdout)
                self.assertEqual("preview detail" in verbose.stdout, command == "check")
                self.assertNotIn("private", verbose.stdout + verbose.stderr)

    def test_playbook_warnings(self):
        (self.root / "controller").symlink_to(ROOT / ".venv")
        (self.root / "probe.py").write_text("""import warnings
from cryptography.utils import CryptographyDeprecationWarning
from ansible.cli import playbook

warnings.warn_explicit("other warning", CryptographyDeprecationWarning,
                       "fixture.py", 18, module="ansible._internal._ssh._ssh_agent")
""")
        self.playbook("controller/bin/python -B probe.py")
        verbose = self.cli("check", "--verbose")
        self.assertEqual(verbose.returncode, 0, verbose.stderr)
        self.assertIn("CryptographyDeprecationWarning: other warning", verbose.stdout)
        self.assertNotIn("DSA is deprecated", verbose.stdout)
        strict = self.cli("check", PYTHONWARNINGS="error:DSA is deprecated")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("CryptographyDeprecationWarning: DSA is deprecated", strict.stderr)

    def test_failure(self):
        self.stub("ruff", "echo 'broken fixture'; exit 1")
        for args in ((), ("--verbose",)):
            result = self.cli("check", *args)
            self.assertEqual(result.returncode, 1)
            self.assertIn("FAIL  Ruff\nbroken fixture", result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
