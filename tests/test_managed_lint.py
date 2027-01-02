"""Exercise Python checks in a disposable checkout."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PythonLint(unittest.TestCase):
    def setUp(self) -> None:
        root = self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / ".venv").symlink_to(ROOT / ".venv")
        for name in ("infra", "pyproject.toml", ".gitignore"):
            shutil.copy(ROOT / name, root)
        for name in ("tools", "lab", "workstation", "tests", "files"):
            shutil.copytree(ROOT / name, root / name, symlinks=True)

    def lint(self, *errors: str) -> None:
        result = subprocess.run(
            ["./infra", "lint"], cwd=self.root, capture_output=True, text=True
        )
        self.assertEqual(
            result.returncode, 1 if errors else 0, result.stdout + result.stderr
        )
        for error in errors:
            self.assertIn(error, result.stderr)

    def test_managed_python(self) -> None:
        lib = self.root / "files/usr/local/lib"
        probe = lib / "nested/probe.py"
        probe.parent.mkdir()
        probe.write_text("count: int = 1\n")
        self.lint()
        for script, source, rule in (
            (probe, "import os\n", "F401"),
            (lib / "r14s-7b.py", "import collections\n", "F401"),
            (probe, 'count = "bad"\n', "invalid-assignment"),
            (lib / "r14s-health.py", 'count: int = "bad"\n', "invalid-assignment"),
        ):
            with self.subTest(script=script.name, rule=rule):
                original = script.read_text()
                script.write_text(original + "\n" + source)
                self.lint(script.name, rule)
                script.write_text(original)

    def test_untracked_entry_points(self) -> None:
        script = self.root / "tools/controller/new command"
        header = "#!/usr/bin/env -S python3 -IB\n"
        (self.root / "ignored.log").write_text(header + "import os\n")
        (self.root / "link.py").symlink_to("ignored.log")
        (self.root / "notes.txt").write_text("Example\n" + header + "import os\n")
        script.write_text(
            header + 'def run() -> int:\n    return 1\nraise RuntimeError("executed")\n'
        )
        self.lint()
        for source, error in (
            ("import os\n", "F401"),
            ('count: int = "bad"\n', "invalid-assignment"),
            (
                "from tools import recover\nprint(recover)\n",
                "cannot import tools.recover",
            ),
            ("def run(value) -> int:\n    return 1\n", "missing annotation"),
        ):
            with self.subTest(error=error):
                script.write_text(header + source)
                self.lint(script.name, error)

    def test_new_source_directory(self) -> None:
        folder = self.root / "commands"
        folder.mkdir()
        (folder / "module.py").write_text("def run(): pass\n")
        (folder / "service.pyi").write_text("def status(port) -> int: ...\n")
        self.lint(
            "module.py",
            "run: missing annotation for return",
            "service.pyi",
            "status: missing annotation for port",
        )

    def test_managed_entry_point_uses_server_python(self) -> None:
        script = self.root / "files/usr/local/sbin/probe"
        script.write_text(
            "#!/usr/bin/python3.11 -IB\n"
            "import sys\n"
            "if sys.version_info < (3, 12):\n"
            '    count: int = "bad"\n'
        )
        self.lint(script.name, "invalid-assignment")

    def test_existing_signatures(self) -> None:
        script = self.root / "tools/catalog.py"
        script.write_text("def require(ok, message): pass\n")
        self.lint(
            script.name,
            "require: missing annotation for ok",
            "require: missing annotation for message",
            "require: missing annotation for return",
        )

    def test_pinned_helper_signatures(self) -> None:
        helper = self.root / "tools/deployment/history.py"
        stub = helper.with_suffix(".pyi")
        source = helper.read_text()
        declarations = stub.read_text()
        self.lint()
        stub.write_text(declarations.replace("latest(job: str)", "latest(job)"))
        self.lint(stub.name, "latest: missing annotation for job")
        stub.write_text(declarations)
        helper.write_text(source.replace("latest(job):", "latest(job, timeout):"))
        self.lint(helper.name, "latest", "signature")
        helper.write_text(source + "\ndef added(): pass\n")
        self.lint(helper.name, "added")
        helper.write_text(source)
        stub.unlink()
        self.lint(helper.name, "latest: missing annotation for job")

    def test_converted_entry_point(self) -> None:
        script = self.root / "lab/base/build"
        script.write_text("#!/usr/bin/env python3\ndef build(): pass\n")
        self.lint(script.name, "build: missing annotation for return")

    def test_committing_does_not_exempt_new_interfaces(self) -> None:
        script = self.root / "tools/controller/doctor.py"
        with script.open("a") as stream:
            stream.write("\ndef publish(value: int):\n    return value\n")
        subprocess.run(["git", "add", script], cwd=self.root, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--no-gpg-sign",
                "-qm",
                "fixture",
            ],
            cwd=self.root,
            check=True,
        )
        self.lint(script.name, "publish", "missing annotation", "return")


if __name__ == "__main__":
    unittest.main()
