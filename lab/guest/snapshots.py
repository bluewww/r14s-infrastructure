"""Check the new filters and restore both sides of a local snapshot rotation."""

import os
import socket
import subprocess
import tempfile
from pathlib import Path

KEPT = (
    "etc/postfix/main.cf",
    "home/bluew/Mail/Inbox/cur/message",
    "usr/local/lib/r14s-health.py",
    "boot/vmlinuz",
    "var/lib/dovecot/index",
    "home/bluew/usr/lib/modules/local",
    "var/cache/other/state",
    "var/cache/apt/archives/test.deb",
    "usr/lib/modules/6.1.0/updates/dkms/local.ko",
    "usr/lib/modules/6.1.0/modules.dep",
)
EXCLUDED = (
    "usr/lib/modules/6.1.0/kernel/drivers/test.ko",
    "usr/share/doc/package/copyright",
    "usr/share/man/man1/example.1",
    "usr/share/locale/de/LC_MESSAGES/example.mo",
    "var/cache/apt/pkgcache.bin",
    "var/cache/apt/srcpkgcache.bin",
)


def fixture(config: Path, root: Path) -> list[str]:
    source = root / "source"
    replacements = {
        "snapshot_root": f"snapshot_root\t{root}/copies/",
        "lockfile": f"lockfile\t{root}/test.pid",
        # rsync --relative preserves only the path after /./ in the transfer.
        "backup": f"backup\t{source}/./\tlocalhost/",
    }
    lines = []
    for line in config.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        key = line.split("\t")[0]
        if key in replacements:
            if key == "backup" and line.split() != ["backup", "/", "localhost/"]:
                raise RuntimeError("Unexpected backup source")
            lines.append(replacements.pop(key))
        elif key in (
            "config_version",
            "cmd_cp",
            "cmd_rm",
            "cmd_rsync",
            "retain",
            "verbose",
            "loglevel",
            "exclude",
            "link_dest",
        ):
            lines.append(line)
        elif key != "cmd_logger":
            raise RuntimeError("Unexpected snapshot option")
    if replacements:
        raise RuntimeError("Incomplete snapshot configuration")
    target = root / "test.conf"
    target.write_text("\n".join(lines) + "\n")
    return ["/usr/bin/rsnapshot", "-c", str(target)]


def run(*args: str) -> None:
    subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=30
    )


def verify() -> None:
    if (
        socket.gethostname() != "r14s-lab"
        or os.geteuid() != 0
        or Path("/etc/r14s-recovery-lab").read_text() != "disposable offline guest\n"
        or set(os.listdir("/sys/class/net")) not in ({"lo"}, {"lo", "lab0"})
    ):
        raise RuntimeError("Expected the isolated lab")
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        root = Path(tmp)
        source = root / "source"
        for name in KEPT + EXCLUDED:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
            path.chmod(0o600)

        old = fixture(Path("/opt/rebuild/files/etc/rsnapshot.conf"), root)
        run(*old, "daily")
        mail = source / KEPT[1]
        mail.write_text("new contents")
        current = fixture(Path("/etc/rsnapshot.conf"), root)
        run(*current, "configtest")
        run(*current, "daily")
        run(*current, "weekly")
        run(*current, "daily")
        run(*current, "weekly")

        def copy(interval: str) -> Path:
            return root / "copies" / interval / "localhost"

        first = copy("weekly.1")
        for interval in ("weekly.1", "weekly.0", "daily.0"):
            backup = copy(interval)
            if not (first / KEPT[0]).samefile(backup / KEPT[0]):
                raise RuntimeError("Unchanged configuration lost its hard link")
            restored = root / interval
            run("/usr/bin/rsync", "-a", f"{backup}/", str(restored))
            expected = KEPT + EXCLUDED if backup == first else KEPT
            actual = {
                str(p.relative_to(restored)) for p in restored.rglob("*") if p.is_file()
            }
            if actual != set(expected):
                raise RuntimeError("Unexpected snapshot file set")
            for name in expected:
                path = restored / name
                data = name if backup == first else (source / name).read_text()
                if path.read_text() != data or path.stat().st_mode & 0o777 != 0o600:
                    raise RuntimeError("Restored data or mode differs")
        print(
            "RESULT Daily and weekly snapshot restores passed. Old copies and hard links preserved.",
            flush=True,
        )
