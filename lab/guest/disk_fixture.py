"""Exercise local mail submission in the host monitor sandbox."""

import os
import runpy
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

if (
    socket.gethostname() != "r14s-lab"
    or not Path("/etc/r14s-recovery-lab").is_file()
    or os.geteuid() != 996
    or "CREDENTIALS_DIRECTORY" in os.environ
):
    raise SystemExit(1)

monitor = runpy.run_path("/usr/local/lib/r14s-monitor/check.py")
fs = SimpleNamespace(f_blocks=100, f_frsize=4096, f_files=100, f_favail=100)
with patch("os.statvfs", return_value=fs):
    for available in (20, 15, 15, 10, 12, 10, 20, 20):
        fs.f_bfree = fs.f_bavail = available
        failed = monitor["collect"](
            [("disk", lambda: monitor["filesystem"](notify=True))]
        )
        if bool(failed) != (available <= 15):
            raise RuntimeError("Wrong heartbeat result")
