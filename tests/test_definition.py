"""Check the reporting release contract without resolving Git revisions."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.controller import release, transaction

DEFINITION = (ROOT / release.DEFINITION).read_bytes()


class Definition(unittest.TestCase):
    def test_reviewed_release(self):
        report = release.parse(DEFINITION)
        self.assertEqual(report.paths, transaction.FILES)
        self.assertEqual(report.receipt_format, 1)
        self.assertEqual(report.helpers, json.loads(DEFINITION)["helpers"])

    def test_invalid_fields(self):
        data = json.loads(DEFINITION)
        helpers = data["helpers"]
        paths = data["paths"]
        for change in (
            {"unknown": 1},
            {"audited": "HEAD"},
            {"approved": "A" * 40},
            {"rollback": "a" * 39},
            {"controller_sha256": "0" * 63},
            {"helpers": None},
            {"helpers": helpers | {"extra.py": "0" * 64}},
            {"helpers": helpers | {"transaction.py": "x" * 64}},
            {"helpers": {k: v for k, v in helpers.items() if k != "live.py"}},
            {"paths": paths[::-1]},
            {"paths": [*paths, paths[0]]},
            {"paths": ["/etc/passwd", *paths[1:]]},
            {"receipt_format": True},
            {"receipt_format": 1.0},
            {"receipt_format": 2},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.parse(json.dumps(data | change).encode())

    def test_invalid_structure(self):
        data = json.loads(DEFINITION)
        raw = json.dumps(data).encode()
        del data["approved"]
        for invalid in (
            b"{",
            b"[]",
            json.dumps(data).encode(),
            b'{"audited": null, ' + raw[1:],
            raw.replace(b'"live.py":', b'"live.py": null, "live.py":'),
        ):
            with self.subTest(raw=invalid), self.assertRaises(ValueError):
                release.parse(invalid)


if __name__ == "__main__":
    unittest.main()
