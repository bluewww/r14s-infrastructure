"""Apply a reporting change and retain the previous files across boots."""

import fcntl
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal, NotRequired, TypedDict

FILES = (
    "/usr/local/lib/r14s-health.py",
    "/usr/local/lib/r14s-7b-baseline.json",
    "/usr/local/lib/r14s-7b.py",
)
ROOT = Path("/var/lib/r14s-deploy")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
TARGET = "r14s-lab"
RECEIPT = ROOT / "transaction.json"


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def guard():
    need(os.geteuid() == 0 and socket.gethostname() == TARGET, "Wrong user or host")
    if TARGET == "trashbox":
        need(
            not os.path.lexists("/etc/r14s-recovery-lab")
            and not os.path.lexists("/etc/r14s-rebuild")
            and Path("/etc/debian_version").read_text().startswith("12."),
            "Expected the live Debian 12 host",
        )
        return
    marker = Path("/etc/r14s-recovery-lab")
    need(
        TARGET == "r14s-lab"
        and marker.resolve() == marker
        and marker.stat().st_uid == 0
        and marker.stat().st_mode == stat.S_IFREG | 0o600
        and marker.read_text() == "disposable offline guest\n"
        and set(os.listdir("/sys/class/net")) in ({"lo"}, {"lo", "lab0"}),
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


def sync_dir(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked():
    guard()
    need(ROOT.resolve() == ROOT, "Unsafe state path")
    if not ROOT.exists():
        ROOT.mkdir(mode=0o700, exist_ok=True)
        sync_dir(ROOT.parent)
    st = ROOT.lstat()
    need(
        st.st_mode == stat.S_IFDIR | 0o700 and st.st_uid == st.st_gid == 0,
        "Unsafe state directory",
    )
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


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
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def current() -> dict[str, bytes]:
    return {name: read(name) for name in FILES}


def apply(source: Mapping[str, bytes], target: Mapping[str, bytes]) -> None:
    actual = current()
    for name in FILES:
        need(actual[name] in (source[name], target[name]), "Unexpected edit " + name)
    for name in FILES:
        if actual[name] != target[name]:
            need(read(name) == source[name], "Concurrent edit " + name)
            write(Path(name), target[name], 0o644)
    need(current() == target, "File verification failed")


@dataclass(frozen=True, slots=True)
class Release:
    revision: str
    before: Mapping[str, bytes]
    after: Mapping[str, bytes]

    def __post_init__(self):
        need(
            self.before.keys() == self.after.keys() == set(FILES),
            "Unexpected deployment scope",
        )
        need(
            all(
                isinstance(value, bytes)
                for image in (self.before, self.after)
                for value in image.values()
            ),
            "Expected deployment file bytes",
        )
        object.__setattr__(self, "before", MappingProxyType(dict(self.before)))
        object.__setattr__(self, "after", MappingProxyType(dict(self.after)))


@dataclass(frozen=True, slots=True)
class Pending:
    release: Release
    boot: str
    timer: str


@dataclass(frozen=True, slots=True)
class Confirmed:
    release: Release
    boot: str


Record = Pending | Confirmed


class Receipt(TypedDict):
    before: dict[str, str]
    after: dict[str, str]
    revision: str
    boot: str
    timer: NotRequired[str]


def validate_revision(revision: str) -> None:
    need(
        isinstance(revision, str) and re.fullmatch(r"lab|[0-9a-f]{40}", revision),
        "Invalid rollback revision",
    )


def validate_boot(boot: str) -> None:
    need(
        isinstance(boot, str)
        and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot),
        "Invalid rollback boot ID",
    )


def unique_fields(pairs):
    fields = dict(pairs)
    need(len(fields) == len(pairs), "Duplicate rollback field")
    return fields


def receipt() -> Receipt | None:
    try:
        data = json.loads(RECEIPT.read_bytes(), object_pairs_hook=unique_fields)
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise RuntimeError("Invalid rollback JSON") from exc
    need(
        isinstance(data, dict)
        and Receipt.__required_keys__ <= data.keys() <= Receipt.__annotations__.keys(),
        "Invalid rollback fields",
    )
    validate_revision(data["revision"])
    validate_boot(data["boot"])
    if "timer" in data:
        need(
            isinstance(data["timer"], str)
            and re.fullmatch(r"r14s-undo-[0-9a-f]{24}", data["timer"]),
            "Invalid rollback timer",
        )
    for image in (data["before"], data["after"]):
        need(
            isinstance(image, dict)
            and image.keys() == set(FILES)
            and all(
                isinstance(value, str)
                and len(value) % 2 == 0
                and re.fullmatch(r"[0-9a-f]*", value)
                for value in image.values()
            ),
            "Invalid rollback files",
        )
    return data


def unpack(record: Receipt, key: Literal["before", "after"]) -> dict[str, bytes]:
    return {name: bytes.fromhex(record[key][name]) for name in FILES}


def read_record() -> Record | None:
    data = receipt()
    if data is None:
        return None
    release = Release(data["revision"], unpack(data, "before"), unpack(data, "after"))
    if "timer" in data:
        return Pending(release, data["boot"], data["timer"])
    return Confirmed(release, data["boot"])


def armed() -> bool:
    return isinstance(read_record(), Pending)


def save(record: Record) -> None:
    release = record.release
    data: Receipt = {
        "before": {name: value.hex() for name, value in release.before.items()},
        "after": {name: value.hex() for name, value in release.after.items()},
        "revision": release.revision,
        "boot": record.boot,
    }
    if isinstance(record, Pending):
        data["timer"] = record.timer
    write(RECEIPT, json.dumps(data).encode(), 0o600)


def install_boot(source: bytes):
    unit = Path("/etc/systemd/system/r14s-deploy-recover.service")
    link = unit.parent / "multi-user.target.wants" / unit.name
    script = ROOT / "transaction.py"
    body = b"""[Unit]
Description=Restore an unconfirmed r14s report update
RequiresMountsFor=/var/lib/r14s-deploy /usr/local/lib
Before=r14s-health.service r14s-review.service r14s-mailreports.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /var/lib/r14s-deploy/transaction.py boot
UMask=0077
NoNewPrivileges=yes
PrivateNetwork=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/r14s-deploy /usr/local/lib
LimitCORE=0
ProtectHome=yes
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    def state():
        info = subprocess.run(
            [
                "systemctl",
                "show",
                "--all",
                unit.name,
                "-p",
                "LoadState,FragmentPath,DropInPaths,UnitFileState,NeedDaemonReload",
            ],
            text=True,
            timeout=15,
            capture_output=True,
        )
        need(info.returncode in (0, 4), "Cannot inspect recovery unit")
        fields = dict(
            line.split("=", 1) for line in info.stdout.splitlines() if "=" in line
        )
        need(
            not fields.get("DropInPaths")
            and fields.get("FragmentPath", "") in ("", str(unit)),
            "Unexpected recovery unit or overrides",
        )
        return fields

    for directory in (unit.parent, link.parent):
        st = directory.stat()
        need(
            directory.resolve() == directory
            and stat.S_ISDIR(st.st_mode)
            and st.st_uid == 0
            and not st.st_mode & 0o022,
            "Unsafe systemd directory",
        )
    if os.path.lexists(link):
        need(link.is_symlink() and link.readlink() == unit, "Unexpected recovery link")
    files = [(script, source, 0o600), (unit, body, 0o644)]
    for path, data, mode in files:
        if os.path.lexists(path):
            st = path.lstat()
            need(
                st.st_mode == stat.S_IFREG | mode
                and st.st_uid == st.st_gid == 0
                and not os.listxattr(path)
                and st.st_nlink == 1
                and st.st_size == len(data)
                and path.read_bytes() == data,
                "Unexpected file " + str(path),
            )
    need(state()["LoadState"] in ("not-found", "loaded"), "Recovery unit unavailable")
    for path, data, mode in files:
        if not os.path.lexists(path):
            write(path, data, mode)
    if not os.path.lexists(link):
        link.symlink_to(unit)
    sync_dir(link.parent)
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=45)
    status = state()
    need(
        status["LoadState"] == "loaded"
        and status["FragmentPath"] == str(unit)
        and status["UnitFileState"] == "enabled"
        and status["NeedDaemonReload"] == "no",
        "Recovery service is not ready for reboot",
    )


def schedule(release: Release, seconds: int) -> Pending:
    boot = BOOT_ID.read_text().strip()
    validate_boot(boot)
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
    pending = Pending(release, boot, unit)
    save(pending)
    return pending


def cancel(unit: str) -> None:
    subprocess.run(
        ["systemctl", "--no-block", "stop", unit + ".timer"], capture_output=True
    )


def restore(record: Pending) -> None:
    apply(record.release.after, record.release.before)
    RECEIPT.unlink()
    sync_dir(ROOT)


def undo(unit: str) -> None:
    with locked():
        record = read_record()
        if not isinstance(record, Pending):
            return
        if unit == "boot" and record.boot != BOOT_ID.read_text().strip():
            restore(record)
            print("Recovered interrupted reporting update at boot.", flush=True)
        elif record.timer == unit:
            restore(record)


def rollback() -> bool:
    with locked():
        record = read_record()
        if record is None:
            return False
        if isinstance(record, Confirmed):
            need(current() == record.release.after, "Unexpected file drift")
            record = schedule(record.release, 60)
        restore(record)
    cancel(record.timer)
    return True


def deploy(
    before: dict[str, bytes],
    after: dict[str, bytes],
    verify: Callable[[], None],
    seconds: int = 420,
    *,
    source: bytes | None = None,
    revision: str = "lab",
) -> bool:
    release = Release(revision, before, after)
    validate_revision(revision)
    need(type(seconds) is int and seconds > 0, "Invalid timeout")
    with locked():
        previous = read_record()
        need(not isinstance(previous, Pending), "Another deployment is running")
        actual = current()
        if actual == release.after:
            need(
                release.before == release.after
                or previous is not None
                and previous.release.after == release.after,
                "Unrecorded target state",
            )
            return False
        need(actual == release.before, "Unexpected file drift")
        install_boot(source if source is not None else Path(__file__).read_bytes())
        pending = schedule(release, seconds)
        print(
            "Boot recovery enabled. Rollback timer armed for",
            seconds,
            "seconds.",
            flush=True,
        )
        try:
            apply(release.before, release.after)
        except BaseException:
            restore(pending)
            cancel(pending.timer)
            raise
    try:
        verify()
        with locked():
            need(read_record() == pending, "Pending transaction changed or expired")
            need(current() == release.after, "Files changed during verification")
            save(Confirmed(release, pending.boot))
    except BaseException:
        with locked():
            active = read_record()
            if isinstance(active, Pending) and active.timer == pending.timer:
                restore(pending)
        cancel(pending.timer)
        raise
    cancel(pending.timer)
    return True


if __name__ == "__main__":
    if (
        Path(__file__).resolve() == ROOT / "transaction.py"
        and socket.gethostname() == "trashbox"
    ):
        TARGET = "trashbox"
    if sys.argv[1:] == ["rollback"]:
        print("Original files restored." if rollback() else "No deployment to undo.")
    elif len(sys.argv) == 2:
        undo(sys.argv[1])
    else:
        sys.exit("Expected a rollback action")
