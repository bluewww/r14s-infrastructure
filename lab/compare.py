"""Compare Maildir contents without exporting names or message text."""

import hashlib
import re
import stat
from collections import Counter
from pathlib import Path
from typing import TypedDict


class Inventory(TypedDict):
    mail_files: int
    mail_bytes: int
    messages: int
    inbox: int
    tree: str


def inventory(root: Path, *, guest: bool = False) -> Inventory:
    tree = hashlib.sha256()
    files = total = 0
    messages = Counter()
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        info = path.lstat()
        directory = stat.S_ISDIR(info.st_mode)
        if not directory and not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise ValueError("Unexpected mailbox entry")
        if guest:
            if (info.st_uid, info.st_gid) != (1000, 1000):
                raise ValueError("Wrong mailbox ownership")
            if stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600):
                raise ValueError("Wrong mailbox permissions")
        if directory:
            continue
        files += 1
        total += info.st_size
        rel = path.relative_to(root).as_posix()
        if re.fullmatch(r"[^/]+/(cur|new)/[^/]+", rel):
            messages[rel.split("/")[0]] += 1
        with path.open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
        tree.update(f"{rel}\0{info.st_mtime_ns}\0{digest}\n".encode())
    return {
        "mail_files": files,
        "mail_bytes": total,
        "messages": sum(messages.values()),
        "inbox": messages["Inbox"],
        "tree": tree.hexdigest(),
    }


def compare(expected: Inventory) -> None:
    root = Path("/home/bluew/Mail")
    if not root.is_dir() or root.resolve() != root:
        raise ValueError("Missing mailbox")
    found = inventory(root, guest=True)
    if found != expected:
        raise ValueError("Mailbox comparison failed")
    for name in ("Inbox", "Drafts", "Junk", "Sent", "Trash"):
        folder = root / name
        if (
            not all((folder / d).is_dir() for d in ("cur", "new", "tmp"))
            or not (folder / "dovecot-uidlist").is_file()
        ):
            raise ValueError("Missing Maildir data")
    print(
        f"RESULT Mailbox exact match. {found['mail_files']} files, "
        f"{found['mail_bytes']} bytes, {found['messages']} messages, "
        f"{found['inbox']} Inbox."
    )
    print(
        "RESULT Five folders with UID lists, flags, file times, ownership and modes checked."
    )


if __name__ == "__main__":
    compare(globals()["EXPECTED_MAIL"])
