"""Boot the disposable VM without a host network adapter."""

import base64
import fcntl
import gzip
import hashlib
import json
import os
import re
import resource
import select
import socket
import stat
import subprocess
import tempfile
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

LAB = Path.home() / ".local/share/r14s-lab"
LOGS = LAB / "logs"
BASE = LAB / "checkpoint.qcow2"
ENV = {"HOME": str(LAB), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(LAB)}


def need(ok: bool, msg: str) -> None:
    if not ok:
        raise RuntimeError(msg)


def digest(p: Path) -> str:
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def image(*args: str | Path) -> bytes:
    return subprocess.check_output(
        ["/usr/bin/qemu-img", *args],
        cwd=LAB,
        env=ENV,
        timeout=150,
        stderr=subprocess.PIPE,
    )


def checkpoint() -> str:
    record = LAB / "checkpoint.sha256"
    for path in (BASE, record):
        need(
            path.resolve() == path
            and path.is_file()
            and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077,
            "Unsafe checkpoint file",
        )
    need(stat.S_IMODE(BASE.stat().st_mode) == 0o400, "Checkpoint must be read-only")
    pin = digest(BASE)
    need(
        record.read_text() == f"{pin}  checkpoint.qcow2\n",
        "Checkpoint checksum mismatch",
    )
    info = json.loads(image("info", "-f", "qcow2", "--output=json", BASE))
    need(
        info["format"] == "qcow2"
        and "backing-filename" not in info
        and not info.get("dirty-flag")
        and "data-file" not in info["format-specific"]["data"]
        and info["virtual-size"] == 24 * 1024**3,
        "Expected a standalone 24 GiB checkpoint",
    )
    return pin


@contextmanager
def guest() -> Generator[Path, None, None]:
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(
        socket.gethostname() == "sandkasten" and os.getuid() == 1000,
        "Run on sandkasten as bluew",
    )
    need(
        LAB.resolve() == LAB
        and LAB.stat().st_uid == os.getuid()
        and stat.S_IMODE(LAB.stat().st_mode) == 0o700,
        "Expected private lab directory",
    )
    with (LAB / "run.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pin = checkpoint()
        LOGS.mkdir(exist_ok=True, mode=0o700)
        need(
            LOGS.resolve() == LOGS
            and LOGS.stat().st_uid == os.getuid()
            and not LOGS.stat().st_mode & 0o077,
            "Unsafe log directory",
        )
        with tempfile.TemporaryDirectory(dir=LAB, prefix="drill-") as work:
            disk = Path(work) / "guest.qcow2"
            image("create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", BASE, disk)
            try:
                yield disk
            finally:
                need(checkpoint() == pin, "Checkpoint changed")
                print("Checkpoint checksum unchanged.", flush=True)


def run(
    disk: Path,
    stage: str,
    script: bytes,
    transfer: Path | None = None,
    temporary: bool = False,
) -> None:
    need(disk.parent.parent == LAB and disk.resolve() == disk, "Unexpected disk")
    args = [
        "/usr/bin/qemu-system-x86_64",
        "-name",
        "r14s-lab",
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "q35,accel=kvm,dump-guest-core=off,mem-merge=off",
        "-cpu",
        "host",
        "-smp",
        "4",
        "-m",
        "4096",
        "-rtc",
        "base=utc",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-nic",
        "none",
        "-drive",
        "file="
        + str(disk)
        + ",format=qcow2,if=none,id=systemdisk,discard=unmap"
        + (",snapshot=on" if temporary else ""),
    ]
    args += [
        "-device",
        "virtio-blk-pci,drive=systemdisk,bootindex=1,addr=0x5",
        "-boot",
        "strict=on",
    ]
    if transfer:
        args += [
            "-drive",
            f"file={transfer},format=raw,if=none,readonly=on,id=media",
            "-device",
            "virtio-blk-pci,drive=media,serial=R14S-IMPORT,addr=0x6",
        ]
    marker = os.urandom(12).hex()
    log_path = LOGS / f"{stage}-{time.time_ns()}.log"
    with log_path.open("x") as log:
        return console(disk, stage, script, transfer, args, marker, log)


def console(
    disk: Path,
    stage: str,
    script: bytes,
    transfer: Path | None,
    args: Sequence[str],
    marker: str,
    log: TextIO,
) -> None:
    vm = subprocess.Popen(
        args,
        env=ENV,
        cwd=LAB,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert vm.stdout is not None

    def send(s: str) -> None:
        assert vm.stdin is not None
        vm.stdin.write(s.encode() + b"\n")
        vm.stdin.flush()

    sent = passed = down = False
    deadline = time.monotonic() + 75
    buf = b""

    def emit(msg: str) -> None:
        print(msg, flush=True)
        print(msg, file=log, flush=True)

    emit(f"Stage {stage}. KVM. No NIC, shared folders or port forwarding.")
    try:
        while time.monotonic() < deadline:
            if not select.select([vm.stdout], [], [], 5)[0]:
                if vm.poll() is not None:
                    break
                continue
            data = os.read(vm.stdout.fileno(), 32768)
            if not data:
                break
            buf += data
            if not sent and b"lab-console# " in buf:
                links = []
                for f in Path(f"/proc/{vm.pid}/fd").iterdir():
                    try:
                        links.append(str(f.readlink()))
                    except FileNotFoundError:
                        pass
                need(
                    "/dev/kvm" in links
                    and "/dev/net/tun" not in links
                    and str(disk) in links
                    and not any("r14s-recovery/" in p for p in links),
                    "Unexpected attachment",
                )
                need(not transfer or str(transfer) in links, "No import media")
                emit("Private serial console ready. KVM and disk attachments checked.")
                time.sleep(0.25)
                send(
                    "stty -echo; export TERM=dumb HISTFILE=/dev/null; set +o history; umask 077; cd /run"
                )
                send("echo; : > lab.gz64")
                enc = base64.b64encode(gzip.compress(script)).decode()
                for i in range(0, len(enc), 900):
                    send("echo " + enc[i : i + 900] + " >>lab.gz64")
                    time.sleep(0.13)
                cmd = f"base64 -d lab.gz64 | gzip -d > lab.sh && echo '{hashlib.sha256(script).hexdigest()}  lab.sh' |sha256sum --quiet -c - && bash /run/lab.sh {int(time.time())}"
                send(
                    f"echo; if {cmd}; then echo; echo FINISHED-{marker}; else echo; echo FAILED-{marker}; fi; sync; systemctl --no-block start poweroff.target"
                )
                sent = True
                deadline = time.monotonic() + 900
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.replace(b"\r", b"")
                if not sent and line.startswith(b"qemu-system-x86_64:"):
                    print(line.decode(errors="replace")[:280])
                if b"reboot: Power down" in line:
                    down = True
                if line == b"FINISHED-" + marker.encode():
                    passed = True
                if line.startswith(b"RESULT ") and re.fullmatch(
                    rb"[A-Za-z0-9 .,=_:/+()-]{1,230}", line
                ):
                    emit(line[7:].decode())
            buf = buf[-6000:]
        code = vm.wait(timeout=5)
        need(
            sent and passed and down and code == 0,
            f"{stage} not confirmed. sent={sent} passed={passed} poweroff={down} exit={code}",
        )
        emit("Stage passed. VM powered off.")
    finally:
        if vm.poll() is None:
            vm.terminate()
            vm.wait(timeout=30)
