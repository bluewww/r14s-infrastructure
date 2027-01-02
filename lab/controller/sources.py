"""Build a read-only VM transfer from the local Restic replica."""

import datetime
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import time
from collections.abc import Mapping, Sequence
from itertools import chain
from pathlib import Path
from typing import Literal, Protocol, TypedDict, TypeVar

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT))
from lab.compare import Inventory, inventory
from tools import recover

REPLICA_SHA = "ce6e8e68995b2af84d9b031718e12526ae16201a3fe30ddfbfc451f50f351f97"
BOX = recover.BOX
LE = recover.LE
LIVE = {
    f"{LE}/live/{name}/{kind}.pem": (name, kind)
    for name in recover.NAMES
    for kind in ("fullchain", "privkey")
}
FULL = [
    "/etc/aliases",
    "/etc/apt/apt.conf.d/52unattended-upgrades-local",
    "/etc/postfix/virtual",
    "/etc/postfix/login_maps.pcre",
    recover.DKIM,
    LE + "/options-ssl-nginx.conf",
    LE + "/ssl-dhparams.pem",
    "/var/www",
    "/var/lib/r14s-backup/inventory",
    *LIVE,
]
MAIL = [BOX, "/var/mail", "/var/lib/dovecot/sieve"]


class Replica(Protocol):
    BASE_ENV: dict[str, str]
    DEST: Path
    PASSWORD: Path
    BINARY: Path


class Snapshot(TypedDict):
    id: str
    tag: str
    timestamp: float
    utc: str


class Metadata(TypedDict):
    uid: int
    gid: int
    mode: int


class File(Metadata):
    type: Literal["file"]
    size: int


class NonFile(Metadata):
    type: Literal["dir", "symlink"]


Listing = dict[str, File | NonFile]
Entry = TypeVar("Entry", bound=Mapping[str, object])


def need(ok: object, msg: str) -> None:
    if not ok:
        raise RuntimeError(msg)


def select_snapshots(
    rows: Mapping[str, tuple[str, str, float, str]],
    last: Mapping[str, float],
    now: float,
) -> dict[str, Snapshot]:
    picks: dict[str, Snapshot] = {}
    for kind, limit in (("full", 30 * 3600), ("mail", 2 * 3600)):
        candidates = [(row[2], sid) for sid, row in rows.items() if row[1] == kind]
        need(candidates, f"No local {kind} snapshot")
        stamp, sid = max(candidates)
        need(stamp == last.get(kind), "Local copy date mismatch")
        need(0 <= now - stamp < limit, f"Stale or future {kind} snapshot")
        picks[kind] = {
            "id": sid,
            "tag": kind,
            "timestamp": stamp,
            "utc": datetime.datetime.fromtimestamp(stamp, datetime.UTC).isoformat(),
        }
    if picks["full"]["timestamp"] > picks["mail"]["timestamp"]:
        picks["mail"] = picks["full"]
    return picks


def local(replica: Replica, *args: str) -> bytes:
    need(args[0] in ("restore", "ls"), "Unexpected Restic operation")
    env = dict(
        replica.BASE_ENV,
        RESTIC_REPOSITORY=str(replica.DEST),
        RESTIC_PASSWORD_FILE=str(replica.PASSWORD),
    )
    result = subprocess.run(
        [replica.BINARY, "--no-cache", "--no-lock", *args],
        check=False,
        stdin=subprocess.DEVNULL,
        env=env,
        capture_output=True,
        timeout=300,
    )
    # Restic diagnostics may include private paths and message IDs.
    if result.returncode or result.stderr:
        raise RuntimeError(
            f"Restic {args[0]} failed with exit {result.returncode} "
            f"and {len(result.stderr.splitlines())} diagnostic lines"
        )
    return result.stdout


def listing(replica: Replica, sid: str) -> Listing:
    entries = {}
    for line in local(replica, "ls", "--json", sid).splitlines():
        entry = json.loads(line)
        if "path" in entry:
            need(entry["path"] not in entries, "Duplicate backup path")
            entries[entry["path"]] = entry
    return entries


def selected(
    kind: str, meta: Mapping[str, Entry], targets: Sequence[str]
) -> dict[str, Entry]:
    result: dict[str, Entry] = {}
    for name in targets:
        need(name in meta, "Backup source missing")
        for parent in Path(name).parents:
            if str(parent) != "/":
                need(str(parent) in meta, "Missing backup parent")
                result[str(parent)] = meta[str(parent)]
        for path, attrs in meta.items():
            if path == name or path.startswith(name + "/"):
                result[path] = attrs
    for p, d in result.items():
        need(
            str(Path(p)) == p
            and p.startswith("/")
            and not p.startswith("//")
            and ".." not in Path(p).parts
            and "\0" not in p
            and "\n" not in p
            and "\r" not in p,
            "Unexpected path",
        )
        need(
            d["type"] in ("dir", "file")
            or (kind == "full" and p in LIVE and d["type"] == "symlink"),
            "Unexpected file type",
        )
        need(
            all(
                result[str(q)]["type"] == "dir"
                for q in Path(p).parents
                if str(q) != "/"
            ),
            "Link in path",
        )
    return result


def extract(
    replica: Replica,
    sid: str,
    kind: str,
    target: Path,
    meta: Listing,
    targets: Sequence[str],
) -> Listing:
    chosen = selected(kind, meta, targets)
    target.mkdir(mode=0o700)
    local(
        replica,
        "restore",
        sid,
        "--target",
        str(target),
        "--verify",
        *chain.from_iterable(("--include", t) for t in targets),
    )
    tree = {"/" + str(p.relative_to(target)) for p in target.rglob("*")}
    need(
        tree == chosen.keys(),
        f"Unexpected {kind} extraction scope. Extra {len(tree - chosen.keys())}, missing {len(chosen.keys() - tree)}",
    )
    for n, v in chosen.items():
        p = target / n[1:]
        st = p.lstat()
        need(
            {"file": stat.S_ISREG, "dir": stat.S_ISDIR, "symlink": stat.S_ISLNK}[
                v["type"]
            ](st.st_mode),
            "Source type mismatch",
        )
        if v["type"] == "file":
            need(
                st.st_size == v["size"] and st.st_nlink == 1,
                "File size or hard link mismatch",
            )
    return chosen


def package(root: Path) -> tuple[Path, Inventory, dict[str, Snapshot]]:
    """Caller holds the operation lock and supplies a private tmpfs directory."""
    need(
        recover.digest(PROJECT / "workstation/replica.py") == REPLICA_SHA,
        "Changed workstation replica helper",
    )
    from workstation import replica

    try:
        replica.private_dir(root)
        replica.private_dir(Path.home() / ".local/share/r14s-lab")
        need(
            replica.sha(replica.private(replica.BINARY)) == replica.BINARY_SHA,
            "Restic binary changed",
        )
        replica.check_local()
        rows = replica.snapshots(replica.local("snapshots", "--json"))
        picks = select_snapshots(
            rows, json.loads(replica.private(replica.CURRENT)), time.time()
        )
    except replica.Problem as error:
        raise RuntimeError(str(error)) from None
    mail_id = picks["mail"]["id"]
    full_id = picks["full"]["id"]
    meta = listing(replica, mail_id)
    need(
        not any(
            p.startswith("/home/") and p.endswith("/Mail") and p != BOX for p in meta
        ),
        "Other mailbox",
    )
    need(
        not any(
            "/home/bluew/" + s in meta
            for s in [
                ".forward",
                ".dovecot.sieve",
                ".procmailrc",
                "sieve",
                ".spamassassin",
            ]
        ),
        "Mail hook changed",
    )
    need(
        BOX in meta and meta[BOX]["uid"] == 1000 and meta[BOX]["gid"] == 1000,
        "Missing mailbox or wrong owner",
    )
    mail = extract(replica, mail_id, "mail", root / "mail", meta, MAIL)
    full = meta if full_id == mail_id else listing(replica, full_id)
    config = extract(replica, full_id, "full", root / "full", full, FULL)
    archive = []
    for name, (domain, kind) in LIVE.items():
        link = os.readlink(root / "full" / name[1:])
        need(
            re.fullmatch(
                rf"\.\./\.\./archive/{re.escape(domain)}/{kind}[0-9]+\.pem", link
            ),
            "Unexpected TLS path",
        )
        archive.append(f"{LE}/archive/{domain}/{Path(link).name}")
    more = extract(replica, full_id, "full", root / "archive", full, archive)
    for path in archive:
        dest = root / "full" / path[1:]
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        (root / "archive" / path[1:]).rename(dest)
    config.update(more)
    recover.Plan().snapshots(
        root / "full", root / "mail", {**recover.reviewed()[1], **recover.PRIVATE_FILES}
    )
    mail.pop("/var/lib/dovecot/sieve/default.svbin", None)
    info = inventory(root / "mail" / BOX[1:])
    media = root / "import.tar"
    with tarfile.open(media, "x", format=tarfile.PAX_FORMAT, dereference=False) as tar:
        for top, nodes in (("full", config), ("mail", mail)):
            base = root / top
            entry = tarfile.TarInfo(top)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o700
            tar.addfile(entry)
            for name, attrs in sorted(nodes.items()):
                path = base / name[1:]
                item = tar.gettarinfo(str(path), arcname=top + name)
                item.uid = attrs["uid"]
                item.gid = attrs["gid"]
                item.uname = item.gname = ""
                item.mode = attrs["mode"] & 0o777
                need(
                    item.isfile() or item.isdir() or (item.issym() and name in LIVE),
                    "Unexpected tar entry",
                )
                if item.isfile():
                    ns = path.stat().st_mtime_ns
                    item.pax_headers = {
                        **item.pax_headers,
                        "mtime": f"{ns // 10**9}.{ns % 10**9:09d}",
                    }
                    with path.open("rb") as src:
                        tar.addfile(item, src)
                else:
                    tar.addfile(item)
    return media, info, picks
