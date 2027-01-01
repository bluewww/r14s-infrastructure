"""One reversible reporting change in the disposable guest."""

import fcntl
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

FILES = (
    "/usr/local/lib/r14s-health.py",
    "/usr/local/lib/r14s-7b-baseline.json",
    "/usr/local/lib/r14s-7b.py",
)
ROOT = Path("/run/drill")
RECEIPT = ROOT / "transaction.json"


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def guard():
    marker = Path("/etc/r14s-recovery-lab")
    need(
        os.geteuid() == 0
        and socket.gethostname() == "r14s-lab"
        and marker.resolve() == marker
        and marker.stat().st_uid == 0
        and marker.stat().st_mode == stat.S_IFREG | 0o600
        and marker.read_text() == "disposable offline guest\n"
        and ROOT.resolve() == ROOT
        and ROOT.stat().st_uid == 0
        and ROOT.stat().st_mode == stat.S_IFDIR | 0o700
        and set(os.listdir("/sys/class/net")) == {"lo", "lab0"},
        "Expected the isolated lab guest",
    )
    need(
        subprocess.check_output(["systemd-detect-virt", "--vm"]).strip()
        in (b"kvm", b"qemu"),
        "Expected a virtual machine",
    )
    for family in ("-4", "-6"):
        need(
            not subprocess.check_output(["ip", family, "route", "show", "default"]),
            "Unexpected default route",
        )


@contextmanager
def locked():
    guard()
    with (ROOT / "transaction.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def read(name):
    path = Path(name)
    info = path.lstat()
    need(
        path.resolve() == path
        and info.st_mode == stat.S_IFREG | 0o644
        and info.st_nlink == 1
        and info.st_uid == info.st_gid == 0
        and not os.listxattr(path),
        "Unsafe file " + name,
    )
    return path.read_bytes()


def write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def current():
    return {name: read(name) for name in FILES}


def apply(source, target):
    actual = current()
    for name in FILES:
        need(actual[name] in (source[name], target[name]), "Unexpected edit " + name)
    for name in FILES:
        if actual[name] != target[name]:
            need(read(name) == source[name], "Concurrent edit " + name)
            write(Path(name), target[name], 0o644)
    need(current() == target, "File verification failed")


def receipt():
    try:
        return json.loads(RECEIPT.read_bytes())
    except FileNotFoundError:
        return {}


def armed():
    return bool(receipt().get("timer"))


def save(record):
    write(RECEIPT, json.dumps(record).encode(), 0o600)


def schedule(record, seconds):
    unit = "r14s-undo-" + os.urandom(12).hex()
    subprocess.run(
        [
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit=" + unit,
            f"--on-active={seconds}s",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/python3",
            "-IB",
            str(ROOT / "transaction.py"),
            unit,
        ],
        check=True,
        timeout=15,
    )
    record["timer"] = unit
    save(record)
    return unit


def cancel(unit):
    subprocess.run(
        ["systemctl", "--no-block", "stop", unit + ".timer"], capture_output=True
    )


def unpack(record, key):
    return {name: bytes.fromhex(record[key][name]) for name in FILES}


def restore(record):
    apply(unpack(record, "after"), unpack(record, "before"))
    RECEIPT.unlink()


def undo(unit):
    with locked():
        record = receipt()
        if record.get("timer") == unit:
            restore(record)


def rollback() -> bool:
    with locked():
        record = receipt()
        if not record:
            return False
        unit = record.get("timer")
        if not unit:
            need(current() == unpack(record, "after"), "Unexpected file drift")
            unit = schedule(record, 60)
        restore(record)
    cancel(unit)
    return True


def deploy(
    before: dict[str, bytes], after: dict[str, bytes], verify, seconds: int = 420
) -> bool:
    need(set(before) == set(after) == set(FILES), "Unexpected deployment scope")
    need(type(seconds) is int and seconds > 0, "Invalid timeout")
    with locked():
        need(not armed(), "Another deployment is running")
        actual = current()
        if actual == after:
            previous = receipt()
            need(
                before == after or previous and unpack(previous, "after") == after,
                "Unrecorded target state",
            )
            return False
        need(actual == before, "Unexpected file drift")
        record = {
            label: {name: data.hex() for name, data in files.items()}
            for label, files in (("before", before), ("after", after))
        }
        unit = schedule(record, seconds)
        try:
            apply(before, after)
        except BaseException:
            restore(record)
            cancel(unit)
            raise
    try:
        verify()
        with locked():
            need(receipt().get("timer") == unit, "Deployment timed out or rolled back")
            need(current() == after, "Files changed during verification")
            del record["timer"]
            save(record)
    except BaseException:
        undo(unit)
        cancel(unit)
        raise
    cancel(unit)
    return True


if __name__ == "__main__":
    undo(sys.argv[1])
