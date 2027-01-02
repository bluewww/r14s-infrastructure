"""Install the pinned monitoring scripts with boot recovery."""

import hashlib
import json
import os
import re
import runpy
import signal
import stat
import subprocess
import time
from pathlib import Path
from types import ModuleType

UNITS = Path("/etc/systemd/system")
DISK = "bluew-disk-check.timer"
PREVIOUS_SHA = "8d9481546aec780af35dba0fc6f9a41cea5d439189f10ead5402aaf962765fcd"
BOOT = UNITS / "r14s-scripts-recover.service"
LINK = UNITS / "multi-user.target.wants" / BOOT.name
ROOT = Path("/var/lib/r14s-deploy")
SCRIPT = ROOT / "scripts.py"
STATE = ROOT / "scripts.state"
UNIT = f"""[Unit]
Description=Restore an interrupted r14s monitoring update
RequiresMountsFor={ROOT} /usr/local/lib /usr/local/bin
Before=r14s-mailreports-scan.service r14s-mailreports.service r14s-restore-check.service r14s-monitor-host.service r14s-monitor-backup.service r14s-health.service r14s-kernel-check.service r14s-review.service rsnapshot@daily.service rsnapshot@weekly.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB {SCRIPT} boot
NoNewPrivileges=yes
PrivateNetwork=yes
ProtectHome=yes
PrivateTmp=yes
UMask=0077
TimeoutStartSec=180
LimitCORE=0

[Install]
WantedBy=multi-user.target
""".encode()


def module(name, source):
    obj = ModuleType(name)
    exec(compile(source, name + ".py", "exec"), vars(obj))
    return obj


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def command(*args, timeout=60):
    p = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout
    )
    need(p.returncode == 0, "Failed: " + " ".join(args[:3]))
    return p.stdout.strip()


def system(*args):
    return command("systemctl", *args)


def read(path, mode):
    if not os.path.lexists(path):
        return None
    st = path.lstat()
    need(
        path.resolve() == path
        and st.st_mode == stat.S_IFREG | mode
        and st.st_nlink == 1
        and st.st_uid == st.st_gid == 0
        and st.st_size < 2**20
        and not os.listxattr(path),
        "Unsafe path " + str(path),
    )
    return path.read_bytes()


class Rollout:
    def __init__(self, data):
        self.tx = module("transaction", data["tx"])
        self.tx.TARGET = data["host"]
        self.tx.guard()
        self.base = data["base"]
        self.revision = data["revision"]
        self.files = {
            Path(name): (
                mode,
                before.encode(),
                None if after is None else after.encode(),
            )
            for name, (mode, before, after) in data["files"].items()
        }
        self.script = (
            (
                data["engine"]
                + "\nif __name__ == '__main__':\n    import sys\n    Rollout("
                + repr(
                    {
                        k: v
                        for k, v in data.items()
                        if k not in ("engine", "live", "mail", "history")
                    }
                )
                + ").recover(sys.argv[1])\n"
            ).encode()
            if "engine" in data
            else None
        )

    def state(self):
        raw = read(STATE, 0o600)
        if raw is None:
            return ""
        value = raw.decode()
        need(
            value == self.revision or re.fullmatch("r14s-scripts-[0-9a-f]{24}", value),
            "Unknown maintenance state",
        )
        return value

    def _prior_release(self):
        if self.tx.TARGET == "r14s-lab":
            # The isolated restore starts from Git without live deployment records.
            return
        record = self.tx.read_record()
        need(
            isinstance(record, self.tx.Confirmed)
            and record.release.revision == "fd3faebfa84760eed7ea6b19cbff28b5186cb155"
            and read(ROOT / "phase9e.state", 0o600) == self.base.encode(),
            "Expected confirmed reporting and Phase 9E releases",
        )
        script = read(ROOT / "phase9e.py", 0o600)
        need(
            script and hashlib.sha256(script).hexdigest() == PREVIOUS_SHA,
            "Phase 9E rollback program differs from the approved release",
        )

    def check_files(self, updated):
        for path, (mode, old, new) in self.files.items():
            need(
                read(path, mode) == (new if updated else old),
                "Unexpected file " + str(path),
            )
        need(
            system("show", "-p", "LoadState", "--value", DISK) == "not-found"
            and not os.path.lexists(UNITS / "timers.target.wants" / DISK),
            "Old disk timer present",
        )
        command("/usr/bin/rsnapshot", "configtest")

    def validate(self, updated):
        self._prior_release()
        self.check_files(updated)
        review = runpy.run_path("/usr/local/lib/r14s-7b.py")
        review["load_pins"]()
        need(len(review["PINS"]) == 66, "Incomplete manifest")
        for name, pin in review["PINS"].items():
            need(review["matches"](Path(name), pin), "Drift at " + name)
        need(review["alias_check"](), "Alias mismatch")
        return review

    def apply(self, updated):
        for path, (mode, old, new) in self.files.items():
            actual = read(path, mode)
            need(actual in (old, new), "Concurrent edit " + str(path))
            target = new if updated else old
            if target == actual:
                continue
            need(target is not None, "Refusing to remove a script")
            self.tx.write(path, target, mode)
        self.check_files(updated)

    def boot_files(self, install=False):
        for directory in (UNITS, LINK.parent, *(p.parent for p in self.files)):
            st = directory.stat()
            need(
                directory.resolve() == directory
                and stat.S_ISDIR(st.st_mode)
                and st.st_uid == 0
                and not st.st_mode & 0o022,
                "Unsafe recovery directory",
            )
        for path, data, mode in ((SCRIPT, self.script, 0o600), (BOOT, UNIT, 0o644)):
            old = read(path, mode)
            if install and old is None:
                self.tx.write(path, data, mode)
            else:
                need(
                    old == data and data is not None,
                    "Unexpected recovery file " + str(path),
                )
        if install and not os.path.lexists(LINK):
            LINK.symlink_to(BOOT)
            self.tx.sync_dir(LINK.parent)
        need(
            LINK.is_symlink() and LINK.readlink() == BOOT, "Missing boot recovery link"
        )
        if install:
            system("daemon-reload")
        props = dict(
            line.split("=", 1)
            for line in system(
                "show",
                "--all",
                BOOT.name,
                "-p",
                "LoadState,FragmentPath,UnitFileState,DropInPaths,NeedDaemonReload,ExecStart",
            ).splitlines()
            if "=" in line
        )
        need(
            props.get("LoadState") == "loaded"
            and props.get("FragmentPath") == str(BOOT)
            and props.get("UnitFileState") == "enabled"
            and props.get("DropInPaths") == ""
            and props.get("NeedDaemonReload") == "no"
            and f"argv[]=/usr/bin/python3 -IB {SCRIPT} boot ;"
            in props.get("ExecStart", ""),
            "Boot recovery unavailable",
        )

    def arm(self, seconds):
        timer = "r14s-scripts-" + os.urandom(12).hex()
        command(
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit=" + timer,
            f"--on-active={seconds}s",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/python3",
            "-IB",
            str(SCRIPT),
            timer,
        )
        need(
            system("is-active", timer + ".timer") == "active", "Missing recovery timer"
        )
        self.tx.write(STATE, timer.encode(), 0o600)
        return timer

    def restore(self):
        self.apply(False)
        STATE.unlink()
        self.tx.sync_dir(ROOT)
        print("Phase 9E scripts restored.", flush=True)

    def recover(self, action):
        with self.tx.locked():
            state = self.state()
            if action == "rollback":
                if not state:
                    self.check_files(False)
                    return
                if state == self.revision:
                    self.check_files(True)
                    state = self.arm(240)
            elif not state or state == self.revision or action not in ("boot", state):
                return
            self.restore()
        if action == "rollback":
            self.tx.cancel(state)

    def ready(self, timer):
        need(self.state() == timer, "Recovery state changed")
        self.boot_files()
        self.check_files(True)
        if timer != self.revision:
            need(
                system("is-active", timer + ".timer") == "active", "Recovery not armed"
            )

    def deploy(self, verify, seconds=1200):
        with self.tx.locked():
            state = self.state()
            if state == self.revision:
                self.ready(state)
                return False
            need(not state, "Another update is pending")
            self.validate(False)
            self.boot_files(install=True)
            timer = self.arm(seconds)
            print(
                f"Boot recovery enabled. Automatic rollback in {seconds} seconds.",
                flush=True,
            )
            try:
                self.apply(True)
                self.ready(timer)
            except BaseException:
                self.restore()
                self.tx.cancel(timer)
                raise
        try:
            verify()
            with self.tx.locked():
                self.ready(timer)
                self.tx.write(STATE, self.revision.encode(), 0o600)
        except BaseException:
            with self.tx.locked():
                if self.state() == timer:
                    self.restore()
            self.tx.cancel(timer)
            raise
        self.tx.cancel(timer)
        with self.tx.locked():
            self.ready(self.revision)
        return True


def health():
    command("systemctl", "start", "r14s-health.service", timeout=750)
    report = json.loads(Path("/var/lib/r14s-health/metrics.json").read_bytes())
    check = report["integrity"]
    need(
        not report["errors"]
        and check["kernel_count"] > 0
        and check["kernel_code"] == check["integrity_code"] == 0
        and 0 <= time.time() - report["stamp"] < 780,
        "Incomplete or failed package checks",
    )
    need(
        system("show", "-p", "ProtectKernelModules", "--value", "r14s-health") == "yes",
        "Kernel protection disabled",
    )


def server_checks(engine, updated):
    review = engine.validate(updated)
    findings = {"critical": [], "review": []}
    review["drift"](findings)
    errors = {item[0] for rows in findings.values() for item in rows}
    errors.update(review["unavailable"])
    need(not errors, "Review failed for " + ", ".join(sorted(errors)))
    queue = command("/usr/sbin/postqueue", "-j")
    need(
        all(json.loads(row)["queue_name"] != "deferred" for row in queue.splitlines()),
        "Deferred mail detected",
    )
    for kind in ("backup", "host"):
        command("systemctl", "start", f"r14s-monitor-{kind}-test.service", timeout=115)
    print(
        "Files, services, backup and host checks, DKIM, queue and aliases passed.",
        flush=True,
    )


def production(data, token, verify_only):
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    os.umask(0o077)
    need(
        os.environ.get("SUDO_USER") == "bluew"
        and data["host"] == "trashbox"
        and re.fullmatch("[0-9a-f]{32}", token),
        "Wrong host, token or user",
    )
    engine = Rollout(data)
    live = module("live", data["live"])
    with engine.tx.locked():
        engine._prior_release()
        state = engine.state()
        need(not state or state == engine.revision, "Pending maintenance rollback")
        if state:
            engine.ready(state)
        else:
            need(not verify_only, "Maintenance release is not installed")
    live.quiet()
    module("history", data["history"]).check()
    server_checks(engine, bool(state))
    fs = os.statvfs("/")
    need(
        fs.f_bavail * fs.f_frsize > 1024**3 and fs.f_favail > 1000,
        "Insufficient disk space",
    )
    if state:
        if verify_only:
            module("mail", data["mail"]).verify_local()
        live.confirm(token)
        with engine.tx.locked():
            engine.ready(engine.revision)
        print(
            "Release already installed. Boot recovery and manual rollback verified.",
            flush=True,
        )
        return
    live.quiet()
    for job in (
        "rsnapshot@daily",
        "rsnapshot@weekly",
        "r14s-backup@check",
        "r14s-backup@retention",
        "r14s-kernel-check",
        "r14s-mailreports-scan",
        "r14s-monitor-host",
        "r14s-monitor-backup",
    ):
        need(
            system("show", "--value", "-p", "ActiveState", job + ".service")
            == "inactive",
            "Wait for " + job,
        )
    need(not Path("/run/rsnapshot.pid").exists(), "Snapshot lock present")

    def verify():
        health()
        server_checks(engine, True)
        module("mail", data["mail"]).verify_local()
        live.confirm(token)
        engine.validate(True)

    signal.alarm(1100)
    try:
        need(engine.deploy(verify), "Concurrent deployment")
    finally:
        signal.alarm(0)
    print(
        "Monitoring scripts confirmed. Rollback timer disarmed. Manual rollback retained across reboots.",
        flush=True,
    )
