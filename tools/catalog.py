"""Build and check the recovery catalog and the server's daily file checks."""

import hashlib
import json
import re
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal, get_args

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "files"
BASE = "/usr/local/lib/r14s-7b-baseline.json"
WORKER = "/usr/local/lib/r14s-7b.py"
PRIVATE = {
    "/etc/postfix/virtual": "76dc466b1ef55ed4e89263a253368689bf985dc3e3bf5c33c169bba67b4791fc",
    "/etc/postfix/login_maps.pcre": "5bb21e8d6d87e0c497f64281dc74fa4da1b1658a6ba23466f620eb21b42fab67",
}
Mode = Literal["0644", "0700", "0755"]
EXECUTABLE: dict[str, Mode] = {
    "/usr/local/sbin/r14s-backup": "0700",
    "/usr/local/bin/bluew-disk-alert.sh": "0755",
    "/etc/letsencrypt/renewal-hooks/deploy/r14s-mta-sts": "0755",
    "/etc/letsencrypt/renewal-hooks/deploy/r14s-mail": "0755",
}
PRIVATE_DIRS = {
    ".ssh", "Mail", "secrets", "full", "mail", "archive", "live", "accounts", "dkim",
    ".git", ".venv", ".ansible", "__pycache__",
}
PRIVATE_NAMES = (
    "shadow", "gshadow", "authorized_keys", "ssh_host_*key*", "virtual", "aliases",
    "login_maps.pcre", "s3.json", "device.json", "restic-password", "password",
    "52unattended-upgrades-local", "*.sieve", "*.svbin", "*.retry", "*.log", "*.url",
    "*.pem", "*.key", "*.private", ".env*", "*.vault", "*.tar*", "*.zip", "*.gpg",
    "*.age", "*.deb", "*.qcow2", "*.img", "*.eml", "*.db", "*.sqlite*",
)


def require(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True, slots=True)
class Entry:
    mode: Mode
    sha256: str

    def __post_init__(self) -> None:
        require(self.mode in get_args(Mode), "Invalid catalog mode")
        require(
            isinstance(self.sha256, str) and re.fullmatch(r"[0-9a-f]{64}", self.sha256),
            "Invalid catalog digest",
        )


Catalog = dict[str, Entry]


def as_dict(entries: Mapping[str, Entry]) -> dict[str, dict[str, str]]:
    return {
        name: {"mode": entry.mode, "sha256": entry.sha256}
        for name, entry in entries.items()
    }


def digest(path: Path) -> str:
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def managed_mode(name: str) -> Mode:
    parts = name.split("/")[1:]
    require(
        re.fullmatch(r"(?:/[a-zA-Z0-9_.@-]+)+", name)
        and name not in PRIVATE
        and not PRIVATE_DIRS.intersection(parts[:-1])
        and all(part not in (".", "..") for part in parts)
        and not any(fnmatchcase(part, pat) for part in parts for pat in PRIVATE_NAMES),
        "Unsafe managed path",
    )
    return EXECUTABLE.get(name, "0644")


def inventory() -> Catalog:
    require(FILES.resolve() == FILES, "Unexpected link at files/")
    entries = {}
    for file in sorted(FILES.rglob("*")):
        mode = file.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "Unexpected link or special file")
        key = "/" + file.relative_to(FILES).as_posix()
        entries[key] = Entry(managed_mode(key), digest(file))
    return entries


def encoded(data: object) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def generated() -> dict[Path, bytes]:
    return render(inventory(), (FILES / WORKER[1:]).read_bytes())


def with_manifest_digest(source: bytes, digest: str) -> bytes:
    code, count = re.subn(
        rb'(?m)^MANIFEST_SHA = "[0-9a-f]{64}"$',
        f'MANIFEST_SHA = "{digest}"'.encode(),
        source,
    )
    require(count == 1, "Missing manifest digest")
    return code


def render(entries: Mapping[str, Entry], original: bytes) -> dict[Path, bytes]:
    base, worker = (FILES / name[1:] for name in (BASE, WORKER))
    require(BASE in entries, "Missing manifest")
    # Hash the checker with just its embedded manifest digest zeroed.
    blank = with_manifest_digest(original, "0" * 64)
    files = {k: v for k, v in entries.items() if k != BASE}
    files[WORKER] = replace(files[WORKER], sha256=hashlib.sha256(blank).hexdigest())
    baseline = encoded({"files": as_dict(files), "maps": PRIVATE})
    pin = hashlib.sha256(baseline).hexdigest()
    code = with_manifest_digest(original, pin)
    files[WORKER] = replace(entries[WORKER], sha256=hashlib.sha256(code).hexdigest())
    files[BASE] = replace(entries[BASE], sha256=pin)
    return {worker: code, base: baseline, ROOT / "catalog.json": encoded(as_dict(files))}


def reviewed() -> tuple[Catalog, dict[str, str]]:
    entries = inventory()
    outputs = render(entries, (FILES / WORKER[1:]).read_bytes())
    for path, data in outputs.items():
        require(path.read_bytes() == data, f"Drift at {path.name}")
    return entries, PRIVATE.copy()


if __name__ == "__main__":
    if sys.argv[1:] == ["--refresh"]:
        outputs = generated()
        for path in outputs:
            require(path.is_file() and path.resolve() == path, "Expected regular file")
            require(path.stat().st_nlink == 1, "Linked output file")
        for path, data in outputs.items():
            if path.read_bytes() != data:
                path.write_bytes(data)
    elif sys.argv[1:]:
        sys.exit("Use catalog.py [--refresh]")
    catalog, confidential = reviewed()
    print(
        f"{len(catalog)} reviewed files. {len(confidential)} maps deferred to restore."
    )
