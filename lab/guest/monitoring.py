"""Rehearse the monitoring migration only in the offline recovery guest."""

import os
import runpy
import subprocess
import sys
import time
import traceback
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from changes import DATA

if TYPE_CHECKING:
    import rollout
else:
    rollout = ModuleType("rollout")
    exec(compile(DATA["engine"], "rollout.py", "exec"), vars(rollout))
engine = rollout.Rollout(DATA)
tx = engine.tx
command = rollout.command
system = rollout.system


def say(message: str) -> None:
    print("RESULT " + message, flush=True)


def disk_alerts() -> None:
    def inbox(level: str) -> set[str]:
        return set(
            command(
                "doveadm",
                "search",
                "-u",
                "bluew",
                "mailbox",
                "INBOX",
                "subject",
                "r14s.ch disk " + level,
            ).splitlines()
        )

    levels = ("warning", "critical", "recovered")
    before = {k: inbox(k) for k in levels}
    unit = "r14s-monitor-host.service"
    override = Path("/run/systemd/system") / (unit + ".d")
    override.mkdir(mode=0o755)
    script = Path("/run/monitor-disk.py")
    tx.write(script, (HERE / "disk_fixture.py").read_bytes(), 0o644)
    reset = b"[Service]\nLoadCredential=\nExecStart=\nExecStart=/usr/bin/python3 -IB /run/monitor-disk.py\n"
    tx.write(override / "lab.conf", reset, 0o644)
    system("daemon-reload")
    try:
        system("start", unit)
    finally:
        (override / "lab.conf").unlink()
        system("daemon-reload")
    deadline = time.monotonic() + 40
    while command("postqueue", "-j") and time.monotonic() < deadline:
        time.sleep(1)
    tx.need(not command("postqueue", "-j"), "Disk alert queue")
    for level in levels:
        tx.need(len(inbox(level) - before[level]) == 1, "Missing or repeated disk mail")
    say(
        "Disk warning, escalation and recovery delivered once each by the sandboxed service."
    )


def delivery() -> None:
    subprocess.run([sys.executable, "-IB", "checks.py"], timeout=330, check=True)


def run(case: str) -> None:
    if case in ("pending-boot", "committed-boot"):
        tx.need(
            (tx.ROOT / "previous-boot").read_bytes() != tx.BOOT_ID.read_bytes(),
            "Boot ID unchanged",
        )
        if case == "committed-boot":
            engine.ready(DATA["revision"])
            engine.validate(True)
            for _ in range(2):
                command(sys.executable, "-IB", str(rollout.SCRIPT), "rollback")
            say("Confirmed update survived reboot. Manual rollback passed twice.")
        else:
            say("Checking automatic recovery after reboot.")
        tx.need(not engine.state(), "Recovery still pending")
        engine.validate(False)
        say("Phase 9E files, permissions, aliases and retired disk timer verified.")
        delivery()
        return

    engine.validate(False)

    def verify() -> None:
        engine.validate(True)
        if case.startswith("arm-"):
            tx.write(tx.ROOT / "previous-boot", tx.BOOT_ID.read_bytes(), 0o600)
            if case == "arm-pending-boot":
                say("Powering down with rollback armed.")
                os._exit(0)
        elif case == "timeout":
            deadline = time.monotonic() + 40
            while engine.state() and time.monotonic() < deadline:
                time.sleep(0.5)
            tx.need(not engine.state(), "Watchdog overdue")
            raise TimeoutError
        elif case == "deploy":
            runpy.run_path("snapshots.py")["verify"]()
            delivery()
            for name in (
                "r14s-7b-network.py",
                "r14s-7b-repository.py",
                "r14s-mailreports.py",
            ):
                runpy.run_path("/usr/local/lib/" + name)
            say("Loaded network, repository and mail report scripts on Debian 12.")
            mail = rollout.module("mail", DATA["mail"])
            before = set(mail.doveadm("search", "mailbox", "INBOX", "all").splitlines())
            mail.verify_local()
            tx.need(
                before
                and set(mail.doveadm("search", "mailbox", "INBOX", "all").splitlines())
                == before,
                "Inbox changed",
            )
            say("Alias test and cleanup preserved all other Inbox UIDs.")
            disk_alerts()
            stamps = Path("/var/lib/apt/periodic")
            stamps.mkdir(exist_ok=True)
            for name in ("update-stamp", "unattended-upgrades-stamp"):
                (stamps / name).touch()
            rollout.health()
            say("Collector and kernel sandbox passed with fixture APT timestamps.")
        else:
            raise ValueError("Unknown case")

    try:
        tx.need(engine.deploy(verify, 8 if case == "timeout" else 1200), "No change")
    except TimeoutError:
        if case != "timeout":
            raise
        tx.need(not engine.state(), "Rollback pending")
        engine.validate(False)
        say("Timer restored the abandoned update.")
        delivery()
        return
    tx.need(not engine.deploy(verify), "Second application repeated the change")
    engine.ready(DATA["revision"])
    say("Update confirmed. Retry made no further changes.")


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        for frame in traceback.extract_tb(exc.__traceback__)[-3:]:
            say(
                f"Check failed in {frame.name} line {frame.lineno} {type(exc).__name__}"
            )
        if isinstance(exc, RuntimeError) and str(exc).startswith(
            ("Failed: ", "Unsafe recovery directory", "Drift at ", "Unexpected file ")
        ):
            say(str(exc))
        raise
