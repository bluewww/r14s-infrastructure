"""Remote end of the first reporting deployment. Requires interactive sudo."""

import json
import os
import pwd
import re
import signal
import socket
import stat
import struct
import time
import subprocess
from pathlib import Path
from types import ModuleType


def module(name, source):
    loaded = ModuleType(name)
    exec(compile(source, name + ".py", "exec"), vars(loaded))
    return loaded


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, timeout=30):
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout
    )
    require(result.returncode == 0, "Failed check " + " ".join(args[:3]))
    return result.stdout.strip()


def quiet():
    require(not Path("/run/reboot-required").exists(), "Review pending reboot")
    for name in (
        "r14s-review",
        "r14s-health",
        "r14s-mailreports",
        "r14s-restore-check",
        "r14s-backup@full",
        "r14s-backup@mail",
        "apt-daily-upgrade",
    ):
        state = run(
            "systemctl", "show", "-p", "ActiveState", "--value", name + ".service"
        )
        require(state == "inactive", "Wait for " + name + " to finish")


def check(tx, files, updated):
    require(tx.current() == files, "Report files differ from Git")
    report = module("health", files[tx.FILES[0]])
    for daemon in ("smtp", "qmgr", "master"):
        found = list(report.events(f"host postfix/{daemon}[7]: fatal: test"))
        expected = ["postfix_fatal"] if daemon != "master" or updated else []
        require(found == expected, "Unexpected report classification")
    worker = module("review", files[tx.FILES[2]])
    worker.load_pins()
    require(len(worker.PINS) == 73, "Incomplete manifest")
    findings = {"critical": [], "review": []}
    worker.drift(findings)
    failed = {item[0] for rows in findings.values() for item in rows}
    failed.update(worker.unavailable)
    require(not failed, "Review failed checks for " + ", ".join(sorted(failed)))
    queue = run("postqueue", "-j")
    require(
        all(json.loads(row)["queue_name"] != "deferred" for row in queue.splitlines()),
        "Deferred mail detected",
    )
    print(
        "Verified 73 paths, services, queue, firewall, DKIM, 15 aliases and four senders.",
        flush=True,
    )
    return report


def confirm(token):
    code = ("final-" + token + "\n").encode()
    account = pwd.getpwnam("bluew")
    path = Path("/run/r14s-9c-" + token + ".sock")
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        try:
            os.chown(path, account.pw_uid, account.pw_gid)
            path.chmod(0o600)
            server.listen(1)
            server.settimeout(45)
            print("CHECK-final-" + token, flush=True)
            conn, _ = server.accept()
            with conn:
                conn.settimeout(240)
                peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                require(
                    struct.unpack("3i", peer)[1] == account.pw_uid,
                    "Unexpected SSH peer",
                )
                conn.sendall(b"READY-" + code)
                with conn.makefile("rb") as reader:
                    require(
                        reader.readline(120) == b"OK-" + code, "Public checks failed"
                    )
                conn.sendall(b"ACK-" + code)
        finally:
            path.unlink(missing_ok=True)


def recovery_ready(tx, data, before, after):
    record = tx.receipt()
    helper = tx.ROOT / "transaction.py"
    require(
        record.get("revision") == data["revision"]
        and tx.unpack(record, "before") == before
        and tx.unpack(record, "after") == after
        and helper.resolve() == helper
        and helper.stat().st_uid == 0
        and helper.stat().st_mode & 0o7777 == 0o600
        and helper.read_bytes() == data["engine"].encode(),
        "Saved rollback material differs from this release",
    )


def verify_rollback(tx, data, before, after, *, pending):
    unit = Path("/etc/systemd/system/r14s-deploy-recover.service")
    link = unit.parent / "multi-user.target.wants" / unit.name
    with tx.locked():
        paths = (
            (tx.RECEIPT, 0o600),
            (tx.ROOT / "transaction.py", 0o600),
            (unit, 0o644),
        )
        for path, mode in paths:
            info = path.lstat()
            require(
                path.resolve() == path
                and info.st_mode == stat.S_IFREG | mode
                and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1,
                "Unsafe recovery file " + str(path),
            )
        recovery_ready(tx, data, before, after)
        require(tx.current() == after, "Installed files changed")
        require(
            link.is_symlink() and link.resolve() == unit, "Recovery boot link missing"
        )
        props = dict(
            line.split("=", 1)
            for line in run(
                "systemctl",
                "show",
                "--all",
                unit.name,
                "-p",
                "LoadState,FragmentPath,DropInPaths,UnitFileState,NeedDaemonReload,ExecStart",
            ).splitlines()
            if "=" in line
        )
        require(
            props.get("LoadState") == "loaded"
            and props.get("FragmentPath") == str(unit)
            and props.get("UnitFileState") == "enabled"
            and props.get("NeedDaemonReload") == "no"
            and props.get("DropInPaths") == ""
            and "argv[]=/usr/bin/python3 -IB /var/lib/r14s-deploy/transaction.py boot ;"
            in props.get("ExecStart", ""),
            "Recovery service is not ready",
        )
        record = tx.receipt()
        if pending:
            timer = record.get("timer", "")
            require(
                re.fullmatch(r"r14s-undo-[a-f0-9]{24}", timer)
                and record.get("boot") == tx.BOOT_ID.read_text().strip()
                and run("systemctl", "is-active", timer + ".timer") == "active",
                "Rollback timer is not armed",
            )
        else:
            require("timer" not in record, "Update still pending")
            for _ in range(20):
                if not run(
                    "systemctl",
                    "list-units",
                    "--no-legend",
                    "--plain",
                    "--no-pager",
                    "--state=active,activating",
                    "r14s-undo-*.timer",
                ):
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Rollback timer still active")
    print(
        "Verified saved files, recovery helper, boot service and timer state.",
        flush=True,
    )


def verify_mail(data):
    mail = module("mailcheck", data["mail"])
    if data["client_test"]:
        mail.verify_client()
    else:
        mail.verify_local()


def verify_installed(tx, data, before, after, token):
    require(not data["client_test"], "Expected automatic mail test")
    require(tx.ROOT.is_dir(), "Missing rollback directory")
    verify_rollback(tx, data, before, after, pending=False)
    saved = tx.RECEIPT.read_bytes()
    report = check(tx, after, True)
    counts = report.mail_logs()
    print(
        "Previous seven days of available logs. "
        f"Authenticated submissions {counts.get('authenticated_submissions', 0)}, "
        f"remote acceptances {counts.get('remote_recipient_sent', 0)}, "
        f"local deliveries {counts.get('local_recipient_sent', 0)}.",
        flush=True,
    )
    if counts.get("short_logs") or counts.get("partial_logs"):
        print("Some log history is incomplete.", flush=True)
    verify_mail(data)
    confirm(token)
    check(tx, after, True)
    verify_rollback(tx, data, before, after, pending=False)
    require(tx.RECEIPT.read_bytes() == saved, "Rollback record changed during test")
    print(
        "Verification passed. Installed files and rollback record unchanged.",
        flush=True,
    )


def main(data, token):
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    os.umask(0o077)
    require(
        os.environ.get("SUDO_USER") == "bluew" and re.fullmatch("[0-9a-f]{32}", token),
        "Unexpected user or token",
    )
    tx = module("transaction", data["engine"])
    tx.TARGET = "trashbox"
    tx.guard()
    before, after = [
        {name: value.encode() for name, value in data[label].items()}
        for label in ("before", "after")
    ]
    require(set(before) == set(after) == set(tx.FILES), "Wrong update scope")
    updated = tx.current() == after
    quiet()
    if data["verify_only"]:
        require(updated, "Expected the confirmed reporting update")
        return verify_installed(tx, data, before, after, token)
    check(tx, after if updated else before, updated)
    for kind in ("backup", "host"):
        run("systemctl", "start", "r14s-monitor-" + kind + "-test.service", timeout=115)
    print("Backup and host checks passed.", flush=True)
    stat = os.statvfs("/")
    require(stat.f_bavail * stat.f_frsize > 1024**3, "Low disk space")
    quiet()

    def verify():
        verify_rollback(tx, data, before, after, pending=True)
        check(tx, after, True)
        verify_mail(data)
        confirm(token)
        check(tx, after, True)
        verify_rollback(tx, data, before, after, pending=True)

    signal.alarm(1050)
    try:
        changed = tx.deploy(
            before,
            after,
            verify,
            seconds=1200,
            source=data["engine"].encode(),
            revision=data["revision"],
        )
        if not changed:
            require(updated, "Another deployment intervened")
            print("Already installed. No new message required.", flush=True)
            confirm(token)
        verify_rollback(tx, data, before, after, pending=False)
    except BaseException:
        if tx.current() == before and not tx.armed():
            print("Original report files are in place.", flush=True)
        else:
            print("Check the recovery record before retrying.", flush=True)
        raise
    finally:
        signal.alarm(0)
    print(
        "Phase 9C confirmed. Automatic rollback disarmed. Manual rollback retained.",
        flush=True,
    )
