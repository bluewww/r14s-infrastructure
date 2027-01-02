"""Pull reviewed r14s snapshots into an independent workstation repository."""

import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import resource
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import TypedDict

HOME = Path.home()
PROJECT = Path(__file__).resolve().parents[1]
DATA = HOME / ".local/share/r14s-recovery"
CONFIG = HOME / ".config/r14s-backup"
DEVICE = HOME / ".config/typ24/swiss-backup/device.json"
HEARTBEATS = HOME / ".config/r14s-monitor"
SOURCE_PASSWORD = CONFIG / "restic-password"
PASSWORD = CONFIG / "independent-password"
DEST = DATA / "repository"
BINARY = DATA / "restic"
ORIGINAL = HOME / ".local/lib/typ24/drill/bin/restic"
BINARY_SHA = "7135345e471b64fe43356f8cc665d33d9e52fb042ba39e5cff77310c46d46857"
ENDPOINT = "https://s3.swiss-backup02.infomaniak.com"
SOURCE = "s3:" + ENDPOINT + "/default/r14s/server"
PIN = "a042c0d7aa203f1ad6e0a7583086f11e20d0f36cdd2f9b8fa2ad04e941816c27"
BASE_ENV = {
    "HOME": str(HOME),
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "GOMAXPROCS": "2",
    "GOMEMLIMIT": "512MiB",
}
CURRENT = DATA / "last-copy.json"
LOCAL_ID = DATA / "local-id"
REMOTE_ID = DATA / "swiss-id"
MAX_SIZE = 20 * 2**30
RESERVE = 10 * 2**30


class Problem(Exception):
    """Only fixed, safe messages from this class are shown to the operator."""


def need(condition: object, message: str) -> None:
    if not condition:
        raise Problem(message)


def private_dir(path: Path) -> None:
    meta = path.lstat()
    need(
        path.resolve() == path
        and stat.S_ISDIR(meta.st_mode)
        and meta.st_uid == os.getuid()
        and not meta.st_mode & 0o077,
        "A private directory is missing or has unsafe permissions.",
    )


def private(path: Path) -> bytes:
    private_dir(path.parent)
    meta = path.lstat()
    need(
        stat.S_ISREG(meta.st_mode)
        and meta.st_uid == os.getuid()
        and not meta.st_mode & 0o077
        and meta.st_nlink == 1,
        "Unsafe credential or state file.",
    )
    return path.read_bytes()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def publish(path: Path, data: bytes, mode: int = 0o600, replace: bool = False) -> None:
    private_dir(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        tmp = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
            if replace:
                tmp.replace(path)
            else:
                os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def start(install: bool = False) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    need(os.getuid() != 0, "Use your regular workstation account.")
    private_dir(CONFIG)
    if install:
        DATA.mkdir(mode=0o700, exist_ok=True)
    private_dir(DATA)
    fd = os.open(DATA / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Problem(
            "Another recovery task is running. Retry after it finishes."
        ) from None
    if install and not BINARY.exists():
        raw = private(ORIGINAL)
        need(sha(raw) == BINARY_SHA, "Unrecognized Restic build.")
        publish(BINARY, raw, 0o700)
    need(sha(private(BINARY)) == BINARY_SHA, "Restic executable changed.")


def keyfile(path: Path) -> bytes:
    key = private(path)
    need(re.fullmatch(rb"[0-9a-f]{64}\n?", key), "Unexpected Restic password format.")
    return key


def credentials() -> dict[str, str]:
    obj = json.loads(private(DEVICE))
    need(
        obj["endpoint"] == ENDPOINT
        and all(
            isinstance(obj[k], str) and obj[k] for k in ("access_key", "secret_key")
        ),
        "Unexpected Swiss Backup settings.",
    )
    return {key: obj[key] for key in ("endpoint", "access_key", "secret_key")}


def invoke(repo: Path | str, password: Path, *args: str, source: bool = False) -> bytes:
    env = dict(
        BASE_ENV, RESTIC_REPOSITORY=str(repo), RESTIC_PASSWORD_FILE=str(password)
    )
    options = ["--no-cache"]
    if source or args[0] in ("cat", "snapshots"):
        options.append("--no-lock")
    if source:
        cfg = credentials()
        keyfile(SOURCE_PASSWORD)
        env.update(
            AWS_ACCESS_KEY_ID=cfg["access_key"], AWS_SECRET_ACCESS_KEY=cfg["secret_key"]
        )
        options += [
            "-o",
            "s3.bucket-lookup=path",
            "-o",
            "s3.connections=2",
        ]
    proc = subprocess.run(
        [BINARY, *options, *args],
        check=False,
        env=env,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=2700 if args[0] in ("copy", "check") else 120,
    )
    need(
        proc.returncode == 0,
        "Restic "
        + args[0]
        + " failed. Check connectivity, disk space and repository locks.",
    )
    return proc.stdout


def remote(*args: str) -> bytes:
    need(
        args in (("cat", "config"), ("snapshots", "--json"), ("list", "locks")),
        "Refusing an unexpected remote operation.",
    )
    return invoke(SOURCE, SOURCE_PASSWORD, *args, source=True)


def local(*args: str) -> bytes:
    need(
        args[0] in ("init", "cat", "snapshots", "check", "copy"),
        "Unsupported local operation.",
    )
    need(DEST.resolve() == DEST and DEST.is_absolute(), "Unsafe local repository path.")
    keyfile(PASSWORD)
    if args[0] == "copy":
        return invoke(
            DEST,
            PASSWORD,
            "copy",
            "--from-repo",
            SOURCE,
            "--from-password-file",
            str(SOURCE_PASSWORD),
            *args[1:],
            source=True,
        )
    return invoke(DEST, PASSWORD, *args)


def repo_id(raw: bytes) -> bytes:
    value = json.loads(raw)["id"]
    need(re.fullmatch("[0-9a-f]{64}", value), "Unexpected repository ID.")
    return value.encode()


def check_source() -> bytes:
    ident = repo_id(remote("cat", "config"))
    need(sha(ident) == PIN, "Swiss repository identity mismatch.")
    return ident


def check_local() -> bytes:
    private_dir(DEST)
    ident = repo_id(local("cat", "config"))
    need(
        private(LOCAL_ID).strip() == ident and sha(ident) != PIN,
        "Local repository identity mismatch.",
    )
    return ident


def initialize(ident: bytes) -> None:
    if not REMOTE_ID.exists():
        publish(REMOTE_ID, ident + b"\n")
    if not PASSWORD.exists():
        need(
            not DEST.exists() and not LOCAL_ID.exists(),
            "Recover the existing local password first.",
        )
        publish(PASSWORD, secrets.token_hex(32).encode() + b"\n")
    if not DEST.exists():
        need(not LOCAL_ID.exists(), "Local repository missing. Refusing to replace it.")
        DEST.mkdir(mode=0o700)
    private_dir(DEST)
    if not LOCAL_ID.exists():
        if not any(DEST.iterdir()):
            local("init", "--repository-version", "2")
        ident = repo_id(local("cat", "config"))
        need(
            sha(ident) != PIN and not json.loads(local("snapshots", "--json")),
            "Unrecognized existing repository.",
        )
        publish(LOCAL_ID, ident + b"\n")


def snapshots(raw: bytes) -> dict[str, tuple[str, str, float, str]]:
    result = {}
    for item in json.loads(raw):
        sid = item["id"]
        tags = item.get("tags")
        need(
            re.fullmatch("[0-9a-f]{64}", sid)
            and item["hostname"] == "r14s.ch"
            and tags in (["mail"], ["full"]),
            "Unexpected backup host, tag or snapshot ID.",
        )
        tag = tags[0]
        required = {"/home", "/var/mail", "/var/lib/dovecot"}
        if tag == "full":
            required |= {
                "/etc",
                "/usr/local",
                "/var/www",
                "/var/lib/r14s-backup/inventory",
            }
        need(required <= set(item["paths"]), "Required backup paths missing.")
        stamp = dt.datetime.fromisoformat(item["time"]).timestamp()
        need(0 < stamp <= time.time() + 300, "Invalid snapshot timestamp.")
        result[sid] = (item.get("original") or sid, tag, stamp, item["tree"])
    return result


def size() -> int:
    def fail(exc: OSError) -> None:
        raise exc

    return sum(
        (Path(folder) / n).lstat().st_size
        for folder, _, names in os.walk(DEST, onerror=fail)
        for n in names
    )


class SyncReport(TypedDict):
    mail: float
    full: float
    count: int
    checked: int
    stamp: int
    bytes: int


def sync(install: bool = False) -> SyncReport:
    print("Checking the Swiss repository and the local destination.", flush=True)
    ident = check_source()
    if install:
        initialize(ident)
    need(private(REMOTE_ID).strip() == ident, "Saved Swiss repository ID changed.")
    check_local()
    need(
        not remote("list", "locks").strip(),
        "Swiss Backup is busy. Retry after maintenance.",
    )
    source = snapshots(remote("snapshots", "--json"))
    latest = {}
    for tag in ("mail", "full"):
        latest[tag] = max(
            (t for _, kind, t, _ in source.values() if kind == tag), default=0
        )
        need(
            latest[tag] > 0, "Missing mail or full snapshots. Existing copies retained."
        )
    previous = json.loads(private(CURRENT)) if CURRENT.exists() else {}
    before = snapshots(local("snapshots", "--json"))
    need(
        len(before) >= previous.get("count", 0),
        "Local snapshot count fell. Inspect the repository.",
    )
    existing = set(before.values())
    missing = [sid for sid, row in source.items() if row not in existing]
    need(
        size() < MAX_SIZE and shutil.disk_usage(DATA).free > RESERVE,
        "Check workstation storage. The local copy needs a capacity review.",
    )
    print(
        f"Swiss snapshots {len(source)}. New to this workstation {len(missing)}.",
        flush=True,
    )
    for offset in range(0, len(missing), 50):
        local("copy", *missing[offset : offset + 50])
    after = snapshots(local("snapshots", "--json"))
    need(
        before.items() <= after.items() and set(source.values()) <= set(after.values()),
        "Copied snapshot verification failed.",
    )
    checked = previous.get("checked", 0)
    if install or not 0 <= time.time() - checked < 7 * 86400:
        print("Checking all local backup data.", flush=True)
        local("check", "--read-data")
        checked = int(time.time())
    elif missing:
        local("check")
    need(
        all(latest[t] >= previous.get(t, 0) for t in latest),
        "Swiss backup history went backwards.",
    )
    report = SyncReport(
        mail=latest["mail"],
        full=latest["full"],
        count=len(after),
        checked=checked,
        stamp=int(time.time()),
        bytes=size(),
    )
    publish(CURRENT, json.dumps(report).encode(), replace=True)
    print(
        f"Verified {len(after)} local snapshots. Stored {report['bytes'] / 2**20:.1f} MiB.",
        flush=True,
    )
    need(
        time.time() - latest["mail"] < 2 * 3600
        and time.time() - latest["full"] < 30 * 3600,
        "Swiss backup overdue. All available copies were retained.",
    )
    return report
