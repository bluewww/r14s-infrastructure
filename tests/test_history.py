"""Test deployment checks with synthetic journal records."""

import datetime as dt
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.deployment import history


class History(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2027, 1, 1, 19, 33, tzinfo=dt.UTC).timestamp()
        self.age = {"mail": 1, "full": 12, "initial": 48, "daily": 14, "weekly": 110}
        self.failed = {}
        self.enterContext(
            patch.object(history.time, "time", side_effect=lambda: self.now)
        )
        self.enterContext(
            patch.object(subprocess, "check_output", side_effect=self.rows)
        )

    def rows(self, args, **kw):
        self.assertEqual(args[0], "/usr/bin/journalctl")
        unit = args[-1]
        job = unit.split("@")[1].split(".")[0]
        records = []

        def add(age, **fields):
            stamp = str(int((self.now - age * 3600) * 1e6))
            records.append(
                json.dumps({"__REALTIME_TIMESTAMP": stamp, **fields}).encode()
            )

        def manager(age, event):
            add(age, _PID="1", UNIT=unit, MESSAGE_ID=event)

        if job in self.failed:
            manager(self.failed[job] + 0.2, history.START)
            add(
                self.failed[job] + 0.1,
                _UID="0",
                _SYSTEMD_UNIT=unit,
                MESSAGE="Lockfile /private/name exists",
            )
            manager(self.failed[job], history.FAILED)
        if job in self.age:
            if unit.startswith("rsnapshot"):
                manager(self.age[job], history.DONE)
            else:
                add(
                    self.age[job],
                    _UID="0",
                    _SYSTEMD_UNIT=unit,
                    MESSAGE=f"r14s {job} successful",
                )
        else:
            add(
                1,
                _PID="42",
                _UID="1000",
                UNIT=unit,
                MESSAGE_ID=history.DONE,
                _SYSTEMD_UNIT=unit,
                MESSAGE=f"r14s {job} successful",
            )
        return b"\n".join(records)

    def test_first_week_and_recovered_daily(self):
        self.failed["daily"] = 110
        with redirect_stdout(io.StringIO()) as out:
            history.check()
        self.assertIn("lock contention", out.getvalue())
        self.assertNotIn("/private", out.getvalue())
        self.assertEqual(out.getvalue().count("not due yet"), 2)

    def test_last_failure_and_stale_or_untrusted_success(self):
        with redirect_stdout(io.StringIO()):
            self.failed["daily"] = 2
            with self.assertRaises(RuntimeError):
                history.check()
            self.failed.clear()
            for key in self.age:
                previous = self.age[key]
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    self.age[key] = 196
                    history.check()
                self.age[key] = previous
            del self.age["weekly"]
            with self.assertRaises(RuntimeError):
                history.check()

    def test_first_due_run_must_succeed(self):
        with redirect_stdout(io.StringIO()):
            for job, day in (("retention", 2), ("check", 3)):
                self.now = dt.datetime(2027, 1, day, 8, 30, tzinfo=dt.UTC).timestamp()
                with self.assertRaisesRegex(RuntimeError, job):
                    history.check()
                self.age[job] = 0
                history.check()
                self.age[job] = 24

    def test_journal_failure(self):
        with patch.object(subprocess, "check_output", side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError, "journal"):
                history.check()


if __name__ == "__main__":
    unittest.main()
