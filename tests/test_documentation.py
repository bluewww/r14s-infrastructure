"""Check documented CLI names without executing command examples."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Documentation(unittest.TestCase):
    def test_commands(self):
        help_text = subprocess.check_output([ROOT / "infra", "--help"], text=True)
        commands = set(re.findall(r"^    ([a-z][a-z-]*)\b", help_text, re.MULTILINE))
        guides = [ROOT / "AGENTS.md", ROOT / "README.md"]
        for folder in ("docs", "lab", "workstation"):
            guides.extend((ROOT / folder).rglob("*.md"))
        for guide in guides:
            for number, line in enumerate(guide.read_text().splitlines(), 1):
                for name in re.findall(r"\./infra ([\w-]+)", line):
                    with self.subTest(file=guide.relative_to(ROOT), line=number):
                        self.assertIn(name, commands)


if __name__ == "__main__":
    unittest.main()
