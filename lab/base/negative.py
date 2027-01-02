"""In the disposable verification boot, exercise the unit guard both ways."""

import json
import os
import socket
import subprocess
from pathlib import Path

import yaml

if (
    os.geteuid() != 0
    or socket.gethostname() != "r14s-lab"
    or os.listdir("/sys/class/net") != ["lo"]
):
    raise SystemExit("Not the isolated lab")
task = yaml.safe_load(Path("/opt/rebuild/tasks/masks.yml").read_bytes())[0]
args = task["ansible.builtin.command"]["argv"]


def test() -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=False,
        input=json.dumps([]),
        text=True,
        capture_output=True,
        timeout=15,
    )


test().check_returncode()
name = "r14s-guard-test.service"
base = Path("/run/systemd/system")
with (base / name).open("x") as unit:
    unit.write(
        "[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"
    )
subprocess.run(["systemctl", "enable", "--runtime", name], check=True)
check = test()
if check.returncode != 1 or check.stderr.strip() != "Unexpected enabled jobs":
    raise SystemExit("Enabled test unit was not rejected correctly")
subprocess.run(["systemctl", "disable", "--runtime", name], check=True)
test().check_returncode()
print(
    "Guard accepted a clean system and rejected an enabled test service. The service never started."
)
