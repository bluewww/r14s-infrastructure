"""Identify tagged server configurations without installing a version file."""

import datetime as dt
import hashlib
import re
import subprocess
from dataclasses import dataclass
from zoneinfo import ZoneInfo

from tools import catalog
from tools.controller import maintenance, observe, transport

TAG = re.compile(r"v(\d{4}\.\d{2}\.\d{2})-([1-9]\d*)")
OID = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Release:
    tag: str
    commit: str
    configuration: str

    def label(self) -> str:
        return f"{self.tag}  (release {self.commit[:12]}, configuration {self.configuration[:12]})"


def releases() -> list[Release]:
    fmt = "%(refname:strip=2) %(objecttype) %(*objectname) %(trailers:key=Configuration,valueonly,separator=%x2C)"
    rows = observe.git(
        "for-each-ref", "--sort=version:refname", "--format=" + fmt, "refs/tags/v*"
    )
    result = []
    for row in rows.decode().splitlines():
        name, kind, commit, config = row.split(" ", 3)
        match = TAG.fullmatch(name)
        if not match:
            continue
        dt.date.fromisoformat(match[1].replace(".", "-"))
        if kind != "tag" or not OID.fullmatch(commit) or not OID.fullmatch(config):
            raise ValueError(f"Invalid release tag {name}")
        if tree(commit) != tree(config):
            raise ValueError(f"Configuration mismatch in {name}")
        result.append(Release(name, commit, config))
    return result


def tree(commit: str) -> bytes:
    return observe.git("rev-parse", "--verify", commit + ":files")


def unique(matches: list[Release]) -> Release | None:
    if len(matches) > 1:
        raise ValueError("Multiple release tags match this configuration")
    return matches[0] if matches else None


def find(commit: str) -> Release | None:
    wanted = tree(commit)
    return unique([r for r in releases() if tree(r.commit) == wanted])


def tag(commit: str, configuration: str, day: dt.date) -> Release:
    if tree(commit) != tree(configuration):
        raise ValueError("Release files differ from the configuration")
    known = releases()
    wanted = tree(commit)
    existing = unique([r for r in known if tree(r.commit) == wanted])
    if existing:
        return existing
    prefix = day.strftime("v%Y.%m.%d-")
    last = max(
        (int(r.tag.removeprefix(prefix)) for r in known if r.tag.startswith(prefix)),
        default=0,
    )
    name = prefix + str(last + 1)
    message = f"r14s.ch {name}\n\nConfiguration: {configuration}"
    observe.git("tag", "-a", name, commit, "-m", message)
    return Release(name, commit, configuration)


def tag_current() -> None:
    head = observe.revision("HEAD")
    maintenance.check()
    config = maintenance.definition(head)["revision"]
    if head != observe.revision("HEAD") or observe.git("status", "--porcelain"):
        raise ValueError("Checkout changed during validation")
    day = dt.datetime.now(ZoneInfo("Europe/Zurich")).date()
    print("Local release", tag(head, config, day).label())


# Read only public, root-owned scripts and their baseline. Never execute remote files.
PROBE = """
import hashlib, os, socket, stat, subprocess, sys
from pathlib import Path
if socket.gethostname() != 'trashbox' or os.geteuid() == 0:
    raise SystemExit(1)
def pending():
    return subprocess.check_output([
        'systemctl', 'list-units', '--no-legend', '--plain', '--no-pager',
        '--state=active,activating', 'r14s-undo-*.timer', 'r14s-9e-*.timer',
        'r14s-scripts-*.timer'], timeout=8).strip()
if pending():
    raise SystemExit(3)
for name in sys.argv[1:]:
    path = Path(name)
    st = path.lstat()
    if (path.resolve() != path or st.st_uid or st.st_gid or st.st_nlink != 1
            or st.st_mode != stat.S_IFREG | 0o644 or st.st_size > 1048576):
        raise SystemExit(1)
    print(hashlib.sha256(path.read_bytes()).hexdigest())
if pending():
    raise SystemExit(3)
"""


def live() -> Release | None:
    names = sorted(maintenance.SCRIPTS)
    reply = subprocess.run(
        transport.session(PROBE, *names),
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=35,
    )
    if reply.returncode == 3:
        raise ValueError("Rollback timer active. Retry after the update finishes.")
    hashes = reply.stdout.splitlines()
    if (
        reply.returncode
        or len(hashes) != len(names)
        or not all(re.fullmatch(rb"[0-9a-f]{64}", h) for h in hashes)
    ):
        raise ValueError("Cannot read the production configuration over SSH")
    matches = []
    manifest = hashes[names.index(catalog.BASE)]
    for item in releases():
        # The manifest covers every managed path. Only expand matching catalogs.
        raw = observe.git("show", item.commit + ":files" + catalog.BASE)
        if hashlib.sha256(raw).hexdigest().encode() != manifest:
            continue
        entries = observe.read_tree(item.commit)
        if all(entries[p].sha256.encode() == h for p, h in zip(names, hashes)):
            matches.append(item)
    return unique(matches)


def show(production: bool, history: bool) -> int:
    if history:
        for item in reversed(releases()):
            print(item.label())
        return 0
    if production:
        result = live()
        if not result:
            print(
                "No matching release. Fetch tags and check for changes with ./infra status --production."
            )
            return 1
        print("Production", result.label())
        return 0
    head = observe.revision("HEAD")
    item = find(head)
    print("Local configuration", item.label() if item else "untagged")
    dirty = (
        " (uncommitted changes ignored)" if observe.git("status", "--porcelain") else ""
    )
    print(f"Checkout {head[:12]}{dirty}")
    return 0
