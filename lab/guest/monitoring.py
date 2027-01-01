"""Rehearse the monitoring migration only in the offline recovery guest."""

import hashlib
import json
import os
import runpy
import stat
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import transaction as tx
from changes import CHANGES

UNITS = Path("/etc/systemd/system")
TIMER = "bluew-disk-check.timer"
PENDING = tx.ROOT / "monitoring-pending"
UNDO = "lab-monitoring-undo"
SOURCE = Path("/opt/rebuild/files")


def say(message):
    print("RESULT " + message, flush=True)


def command(*args):
    return subprocess.check_output(args, text=True, timeout=300).strip()


def system(*args):
    return command("systemctl", *args)


def original(name):
    data = (SOURCE / name[1:]).read_bytes()
    tx.need(hashlib.sha256(data).hexdigest() == CHANGES[name][0], "Base mismatch")
    return data


def contents(name):
    path = Path(name)
    if not os.path.lexists(path):
        return None
    st = path.lstat()
    tx.need(
        path.resolve() == path
        and st.st_mode == stat.S_IFREG | CHANGES[name][1]
        and st.st_uid == st.st_gid == 0
        and st.st_nlink == 1
        and not os.listxattr(path),
        "Unsafe path",
    )
    return path.read_bytes()


def installed(updated):
    for name, (_, _, data) in CHANGES.items():
        tx.need(contents(name) == (data if updated else original(name)), "Wrong file")
    review = runpy.run_path("/usr/local/lib/r14s-7b.py")
    review["load_pins"]()
    tx.need(len(review["PINS"]) == (66 if updated else 73), "Incomplete baseline")
    for name, pin in review["PINS"].items():
        tx.need(review["matches"](Path(name), pin), "Drift")
    tx.need(review["alias_check"](), "Alias mismatch")
    if updated:
        tx.need(
            system("show", "-p", "LoadState", "--value", TIMER) == "not-found",
            "Old timer still loaded",
        )
    else:
        tx.need(system("is-enabled", TIMER) == "enabled", "Timer not enabled")
        tx.need(system("is-active", TIMER) == "active", "Timer not running")
    say(
        "Verified updated files and aliases."
        if updated
        else "Verified original bytes, permissions, aliases and active disk timer."
    )


def apply(updated):
    for name, (_, mode, data) in CHANGES.items():
        old = original(name)
        current = contents(name)
        tx.need(current in (old, data), "Unexpected edit")
        target = data if updated else old
        if target == current:
            continue
        if target is None:
            Path(name).unlink()
            tx.sync_dir(Path(name).parent)
        else:
            tx.write(Path(name), target, mode)
    system("daemon-reload")


def restore():
    apply(False)
    system("enable", "--now", TIMER)
    installed(False)
    PENDING.unlink(missing_ok=True)
    tx.sync_dir(tx.ROOT)


def arm(seconds):
    system("enable", "--now", TIMER)
    installed(False)
    for name in ("transaction.py", "monitoring.py", "changes.py"):
        tx.write(tx.ROOT / name, (HERE / name).read_bytes(), 0o600)
    recovery = f"""[Unit]
Description=Undo an interrupted lab migration
ConditionPathExists={PENDING}
After=local-fs.target
Before=r14s-monitor-host.service r14s-health.service r14s-review.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB {tx.ROOT}/monitoring.py undo

[Install]
WantedBy=multi-user.target
"""
    tx.write(UNITS / (UNDO + ".service"), recovery.encode(), 0o644)
    system("enable", UNDO + ".service")
    command(
        "systemd-run",
        "--quiet",
        "--unit=" + UNDO + "-timeout",
        f"--on-active={seconds}s",
        "--timer-property=AccuracySec=1s",
        "/usr/bin/python3",
        "-IB",
        str(tx.ROOT / "monitoring.py"),
        "undo",
    )
    tx.write(tx.ROOT / "previous-boot", tx.BOOT_ID.read_bytes(), 0o600)
    tx.write(PENDING, b"pending\n", 0o600)
    system("disable", "--now", TIMER)
    apply(True)
    installed(True)


def confirm():
    tx.need(PENDING.is_file(), "Rollback expired")
    installed(True)
    PENDING.unlink()
    tx.sync_dir(tx.ROOT)
    system("stop", UNDO + "-timeout.timer")


def health():
    stamps = Path("/var/lib/apt/periodic")
    stamps.mkdir(exist_ok=True)
    for name in ("update-stamp", "unattended-upgrades-stamp"):
        (stamps / name).touch()
    say("APT timers are masked. Using fixture timestamps for the collector.")
    system("start", "r14s-health.service")
    report = json.loads(Path("/var/lib/r14s-health/metrics.json").read_bytes())
    check = report["integrity"]
    tx.need(
        not report["errors"]
        and check["kernel_count"] > 0
        and check["kernel_code"] == check["integrity_code"] == 0,
        "Incomplete package checks",
    )
    tx.need(
        system("show", "-p", "ProtectKernelModules", "--value", "r14s-health") == "yes",
        "Kernel protection disabled",
    )
    say("Collector read logs, certificates and package checks. Kernel sandbox passed.")


def disk_alerts():
    def inbox(level):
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


def delivery():
    subprocess.run([sys.executable, "-IB", "checks.py"], timeout=330, check=True)


def run(case):
    tx.guard()
    if case == "undo":
        with tx.locked():
            if PENDING.exists():
                restore()
        return
    if case in ("pending-boot", "committed-boot"):
        tx.need(
            (tx.ROOT / "previous-boot").read_bytes() != tx.BOOT_ID.read_bytes(),
            "Boot ID unchanged",
        )
        tx.need(not PENDING.exists(), "Still pending after reboot")
        if case == "committed-boot":
            installed(True)
            with tx.locked():
                tx.write(PENDING, b"pending\n", 0o600)
                restore()
            say("Confirmed update survived reboot. Manual rollback passed.")
        else:
            installed(False)
            say("Boot service restored the interrupted update.")
        delivery()
        return
    with tx.locked():
        arm(8 if case == "timeout" else 600)
    if case == "arm-pending-boot":
        say("Powering down with rollback armed.")
        return
    if case == "timeout":
        deadline = time.monotonic() + 40
        while PENDING.exists() and time.monotonic() < deadline:
            time.sleep(0.5)
        tx.need(not PENDING.exists(), "Watchdog overdue")
        installed(False)
        say("Timer restored the abandoned update.")
        delivery()
        return
    if case == "deploy":
        delivery()
        disk_alerts()
        health()
    else:
        tx.need(case == "arm-committed-boot", "Unexpected test")
    with tx.locked():
        confirm()
    say("Update confirmed. Rollback disarmed.")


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
        if isinstance(exc, subprocess.CalledProcessError):
            say(f"Command {exc.cmd[0]} {exc.cmd[1]} exit {exc.returncode}")
            for unit in ("r14s-kernel-check", "r14s-health", "r14s-monitor-host", UNDO):
                if (
                    system("show", "-p", "ActiveState", "--value", unit + ".service")
                    == "failed"
                ):
                    say("Failed service " + unit)
                    for line in command(
                        "journalctl", "-b", "-u", unit, "-o", "cat", "--no-pager"
                    ).splitlines():
                        if line.startswith("Unavailable ") or "Error:" in line:
                            say(line.split(":")[0][:100])
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        say(
            f"Monitoring test failed in {frame.name} line {frame.lineno} {type(exc).__name__}"
        )
        raise
