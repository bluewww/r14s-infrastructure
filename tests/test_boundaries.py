"""Exercise the import rules on candidate changes and packaged source."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import check_imports
from tools.controller import observe


class Boundaries(unittest.TestCase):
    def test_forbidden_edges(self):
        for path, source in (
            ("tools/catalog.py", "import os, tools.controller.deploy as deploy"),
            ("tools/recover.py", "from workstation import replica"),
            ("tools/controller/new.py", "from tools import recover"),
            ("tools/controller/deploy.py", "from ..deployment import live"),
            ("tools/deployment/live.py", "from tools import catalog"),
            ("tools/deployment/new.py", "import requests"),
            ("lab/guest/client.py", "def main():\n    import workstation.replica"),
            ("lab/guest/rehearse.py", "from lab.controller import vm"),
            ("workstation/replica.py", "import tools.controller"),
            ("tools/misplaced.py", "import sys"),
        ):
            with self.subTest(path=path, source=source):
                errors = list(check_imports.violations(Path(path), source))
                self.assertEqual(len(errors), 1)
                self.assertIn(path, errors[0])

    def test_standalone_probes_and_rollback(self):
        report = observe.reporting()
        rollback = observe.git("show", report.rollback + ":tools/transaction.py")
        sources = {"transaction.py": rollback.decode()}
        for name, approved in (("lab.py", None), ("production.py", report.approved)):
            _, sources[name] = observe.probe_source(report.audited, approved=approved)
        for name, source in sources.items():
            with self.subTest(name=name):
                path = Path("tools/deployment") / name
                self.assertEqual(list(check_imports.violations(path, source)), [])


if __name__ == "__main__":
    unittest.main()
