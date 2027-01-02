"""Read only the pinned r14s repository. Never run retention, backup, prune or unlock."""

import datetime
import fcntl
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO, NotRequired, TypedDict, overload

BASE = Path("/var/lib/r14s-backup")
SCRATCH = Path("/run/r14s-restore-check")
MAIL = {"/home", "/var/mail", "/var/lib/dovecot"}
FULL = MAIL | {
    "/etc",
    "/root",
    "/usr/local",
    "/var/www",
    "/var/lib/letsencrypt",
    "/var/lib/spamassassin",
    "/var/spool/cron",
    "/var/lib/dpkg/status",
    "/var/lib/apt/extended_states",
    str(BASE / "inventory"),
}
CONFIG = ("/etc/postfix/main.cf", "/etc/postfix/master.cf", "/etc/dovecot/dovecot.conf")
INVENTORY = tuple(
    str(BASE / "inventory" / name) for name in ("packages", "manual", "services")
)
BOX = "/home/bluew/Mail/Inbox/cur"
DAY = 86400


class Snapshot(TypedDict):
    hostname: str
    tags: NotRequired[list[str] | None]
    time: str
    id: str
    paths: list[str]


class Failure(Exception):
    pass


def need(ok: object, label: str) -> None:
    if not ok:
        raise Failure(label)


def secure(path: Path) -> bool:
    st = path.lstat()
    return (
        path.resolve() == path
        and stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and st.st_nlink == 1
        and not st.st_mode & 0o077
        and 0 < st.st_size < 16384
    )


class Reader:
    def __init__(self) -> None:
        need(
            BASE.resolve() == BASE
            and BASE.stat().st_uid == 0
            and not BASE.stat().st_mode & 0o077
            and all(secure(BASE / n) for n in ("password", "repository-id", "s3.json")),
            "Backup credential permissions changed.",
        )
        settings = json.loads((BASE / "s3.json").read_text())
        self.env = dict(
            PATH="/usr/sbin:/usr/bin:/sbin:/bin",
            HOME="/root",
            GOMAXPROCS="1",
            GOMEMLIMIT="180MiB",
            RESTIC_REPOSITORY="s3:https://s3.swiss-backup02.infomaniak.com/default/r14s/server",
            RESTIC_PASSWORD_FILE=str(BASE / "password"),
            AWS_ACCESS_KEY_ID=settings["access_key"],
            AWS_SECRET_ACCESS_KEY=settings["secret_key"],
        )
        expected = (BASE / "repository-id").read_text().strip()
        need(
            re.fullmatch("[a-f0-9]{64}", expected)
            and json.loads(self.run("cat", "config"))["id"] == expected,
            "Repository identity mismatch.",
        )

    @overload
    def run(self, *args: str, output: None = None) -> bytes: ...

    @overload
    def run(self, *args: str, output: BinaryIO) -> None: ...

    def run(self, *args: str, output: BinaryIO | None = None) -> bytes | None:
        need(args[0] in {"cat", "snapshots", "ls", "dump"}, "Unexpected operation.")
        p = subprocess.run(
            [
                "/usr/bin/restic",
                "--no-cache",
                "--no-lock",
                "-o",
                "s3.bucket-lookup=path",
                "-o",
                "s3.connections=1",
                *args,
            ],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=output if output is not None else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=65,
            check=True,
        )
        return p.stdout


def select(rows: list[Snapshot], tag: str, now: int) -> tuple[int, str]:
    items = []
    roots = FULL if tag == "full" else MAIL
    for row in rows:
        if row["hostname"] != "r14s.ch" or tag not in (row.get("tags") or []):
            continue
        stamp = int(datetime.datetime.fromisoformat(row["time"]).timestamp())
        need(
            stamp <= now + 300 and re.fullmatch("[a-f0-9]{64}", row["id"]),
            "Invalid snapshot metadata.",
        )
        if stamp > now - 8 * DAY:
            need(
                roots.issubset(row["paths"]),
                tag.capitalize() + " snapshot is missing a required source.",
            )
        items.append((stamp, row["id"]))
    # Mail runs at minute 15 every hour. Full runs at 07:30 UTC.
    # Require a new snapshot for the latest completed window, even when the
    # previous snapshot is still inside the independent heartbeat's age limit.
    period, offset = (DAY, 7 * 3600 + 30 * 60) if tag == "full" else (3600, 15 * 60)
    grace = 15 * 60 if tag == "full" else 30 * 60
    due = ((now - offset - grace) // period) * period + offset
    need(
        items
        and max(items)[0] >= due - 60
        and now - max(items)[0] <= (30 if tag == "full" else 2) * 3600,
        tag.capitalize() + " snapshot missing or overdue.",
    )
    return max(items)


def listing(reader: Reader, snapshot: str, *paths: str) -> dict[str, int]:
    entries = {}
    for line in reader.run("ls", "--json", snapshot, *paths).splitlines():
        node = json.loads(line)
        if node.get("type") == "file":
            entries[node["path"]] = int(node.get("size", 0))
    return entries


def extract(reader: Reader, snapshot: str, path: str, size: int) -> None:
    # dump to an anonymous file. No archive paths, permissions, links or owners are applied.
    need(0 < size <= 2**20, "Restore sample has an unexpected size.")
    with tempfile.TemporaryFile(dir=SCRATCH) as f:
        reader.run("dump", snapshot, path, output=f)
        need(os.fstat(f.fileno()).st_size == size, "Restored file size mismatch.")
        # An actual read-back detects unreadable output without parsing message contents.
        f.seek(0)
        need(len(f.read(size + 1)) == size, "Could not read back restored sample.")


def inspect_repo(reader: Reader, previous: dict[str, int], now: int) -> dict[str, int]:
    rows = json.loads(reader.run("snapshots", "--json", "--host", "r14s.ch"))
    full, fsid = select(rows, "full", now)
    mail, msid = select(rows, "mail", now)
    config_at = previous.get("config_at", 0)
    sample_at = previous.get("sample_at", 0)
    if not config_at or now - config_at >= 7 * DAY:
        entries = listing(reader, fsid, *CONFIG, *INVENTORY)
        need(
            all(entries.get(p, 0) > 0 for p in (*CONFIG, *INVENTORY)),
            "Configuration or recovery inventory missing.",
        )
        for p in CONFIG:
            extract(reader, fsid, p, entries[p])
        config_at = now
    if not sample_at or now - sample_at >= 30 * DAY:
        entries = listing(reader, msid, BOX)
        eligible = [
            p
            for p, size in entries.items()
            if 256 <= size <= 256 * 1024
            and str(Path(p).parent) == BOX
            and re.fullmatch(r"[A-Za-z0-9.,_:+\-=]{1,255}", Path(p).name)
        ]
        need(eligible, "No suitable mailbox sample in the latest mail backup.")
        # Select across different sizes. No subject, name, address or message is logged.
        ordered = sorted(eligible, key=entries.__getitem__)
        n = min(3, len(ordered))
        groups = [
            ordered[i * len(ordered) // n : (i + 1) * len(ordered) // n]
            for i in range(n)
        ]
        for group in groups:
            p = secrets.choice(group)
            extract(reader, msid, p, entries[p])
        sample_at = now
    return dict(config_at=config_at, sample_at=sample_at, full_at=full, mail_at=mail)


def verify(previous: dict[str, int], now: int) -> dict[str, int]:
    need(
        SCRATCH.resolve() == SCRATCH
        and SCRATCH.stat().st_uid == 0
        and not SCRATCH.stat().st_mode & 0o077,
        "Unsafe recovery test directory.",
    )
    # Share the existing local job lock. A running backup always takes priority.
    with (BASE / "job.lock").open("rb") as lock:
        for attempt in range(3):
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if attempt == 2:
                    raise
                import time

                time.sleep(20)
        return inspect_repo(Reader(), previous, now)
