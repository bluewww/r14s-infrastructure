"""Simulate both heartbeats without touching systemd, mail or the network."""

import importlib.util
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = (
    Path(__file__).resolve().parents[1] / "files/usr/local/lib/r14s-monitor/check.py"
)


class Heartbeat(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("monitor", SCRIPT)
        assert spec and spec.loader
        self.monitor = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.monitor)
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch.dict(
                os.environ,
                STATE_DIRECTORY=str(self.state),
                CREDENTIALS_DIRECTORY=str(self.state),
            )
        )
        self.failed = set()
        self.overdue = set()
        self.disk = SimpleNamespace(
            f_frsize=4096,
            f_blocks=1100,
            f_bfree=251,
            f_bavail=151,
            f_files=100,
            f_favail=90,
        )
        self.enterContext(patch("os.statvfs", return_value=self.disk))
        self.queue = self.enterContext(patch.object(subprocess, "run"))
        self.ping = self.enterContext(patch.object(self.monitor, "send"))
        self.enterContext(
            patch.multiple(
                self.monitor,
                cmd=self.cmd,
                sts=lambda: None,
                network=lambda: [],
                journal_time=self.timestamp,
            )
        )

        self.root = self.state / "fixture"
        for name in ("r14s-review", "r14s-restore-check", "r14s-health"):
            status = self.root / "var/lib" / name / "status.json"
            status.parent.mkdir(parents=True)
            status.write_text(
                json.dumps(
                    dict(
                        ok=True, partial=False, upgrade_errors=False, stamp=time.time()
                    )
                )
            )
        for name in (
            "proc/uptime",
            "etc/systemd/system/r14s-mailreports.timer",
            "var/lib/apt/periodic/update-stamp",
            "var/lib/apt/periodic/unattended-upgrades-stamp",
        ):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("1.0 0")
        self.enterContext(patch.object(self.monitor, "Path", self.file))

    def file(self, name):
        path = Path(name)
        return (
            path
            if path.is_relative_to(self.state)
            else self.root / path.relative_to("/")
        )

    def timestamp(self, unit):
        return 1 if unit in self.overdue else time.time()

    def cmd(self, *args):
        if args[0] == "/usr/bin/timedatectl":
            return "yes"
        if args[0] == "/usr/sbin/postqueue":
            return ""
        self.assertEqual(args[0], "/usr/bin/systemctl")
        if "--failed" in args:
            return "\n".join(self.failed)
        blocks = []
        for unit in args[args.index("-p") + 2 :]:
            self.assertNotEqual(unit, "bluew-disk-check.timer")
            active = (
                "active"
                if unit.endswith(".timer") or unit[:-8] in self.monitor.SERVICES
                else "inactive"
            )
            status = (
                "ActiveState=failed\nResult=exit-code"
                if unit in self.failed
                else f"ActiveState={active}\nResult=success"
            )
            blocks.append(f"Id={unit}\n{status}")
        return "\n\n".join(blocks)

    def run_job(self, job="host", mode="send", *, healthy):
        self.ping.reset_mock()
        output = io.StringIO()
        with redirect_stdout(output):
            code = self.monitor.main([job, mode])
        self.assertEqual(code, 0 if healthy else 1, output.getvalue())
        self.assertEqual(self.ping.call_count, int(healthy and mode == "send"))
        return output.getvalue()

    def test_warn_escalate_and_recover_once_per_incident(self):
        self.run_job(healthy=True)
        self.queue.assert_not_called()
        for available in [150, 150, 100, 110, 100]:
            self.disk.f_bavail = available
            self.disk.f_bfree = available + 100
            self.run_job(healthy=False)
        self.disk.f_bavail, self.disk.f_bfree = 160, 260
        self.run_job(healthy=True)
        self.run_job(healthy=True)
        self.assertEqual(self.queue.call_count, 3)
        for call, level in zip(
            self.queue.call_args_list, ["warning", "critical", "recovered"], strict=True
        ):
            self.assertEqual(
                call.args[0],
                ["/usr/sbin/sendmail", "-i", "-f", "bluew@r14s.ch", "bluew@r14s.ch"],
            )
            self.assertIn(level, call.kwargs["input"].decode().lower())
            self.assertTrue(call.kwargs["check"])

    def test_inode_shortage_and_dry_run(self):
        self.disk.f_favail = 10
        self.run_job(mode="test", healthy=False)
        self.queue.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [self.root])
        self.run_job(healthy=False)
        self.assertIn(b"Inodes used: 90%", self.queue.call_args.kwargs["input"])
        self.disk.f_favail = 25
        self.run_job(mode="test", healthy=True)
        self.queue.assert_called_once()
        self.run_job(healthy=True)
        self.assertEqual(self.queue.call_count, 2)

    def test_invalid_state_blocks_heartbeat_without_sending_mail(self):
        (self.state / "disk").write_text("invalid")
        self.run_job(healthy=False)
        self.queue.assert_not_called()

    def test_mail_failure_retries_before_resuming_heartbeat(self):
        self.disk.f_favail = 15
        self.run_job(healthy=False)
        self.disk.f_favail = 16
        self.queue.side_effect = subprocess.TimeoutExpired("sendmail", 12)
        self.run_job(healthy=False)
        self.queue.side_effect = None
        self.run_job(healthy=True)
        self.assertEqual(self.queue.call_count, 3)

    def test_restore_failure_immediately_blocks_only_backup_heartbeat(self):
        self.failed.add("r14s-restore-check.service")
        self.run_job(healthy=True)
        self.assertIn("restore-check", self.run_job("backup", healthy=False))
        self.failed.clear()
        self.run_job("backup", healthy=True)
        self.failed.add("nginx.service")
        self.run_job(healthy=False)
        self.queue.assert_not_called()

    def test_maintenance_names_overdue_service(self):
        self.overdue.add("logrotate.service")
        self.assertIn("maintenance-logrotate", self.run_job("backup", healthy=False))
        self.run_job(healthy=True)
        self.queue.assert_not_called()
