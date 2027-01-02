"""Run as the workstation user. Only the kit command asks for a passphrase."""

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from collections.abc import Mapping
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replica as r

INDEX = r.DATA / "kit.json"
GUIDE = r.PROJECT / "workstation/RECOVER.txt"


def git(*args: str, data: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["/usr/bin/git", "--no-optional-locks", "-C", r.PROJECT, *args],
        input=data,
        capture_output=True,
        timeout=60,
        check=False,
        env=dict(r.BASE_ENV, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL="/dev/null"),
    )
    r.need(result.returncode == 0, "Cannot verify the infrastructure Git history.")
    return result.stdout


def sources() -> dict[str, bytes]:
    r.private_dir(r.PROJECT)
    r.need(
        not git("status", "--porcelain", "--untracked-files=normal"),
        "Infrastructure checkout changed. Review and commit it, then rebuild the kit.",
    )
    r.need(
        git("rev-parse", "--is-shallow-repository").strip() == b"false",
        "A complete Git checkout is required.",
    )
    ids = {
        "swiss": r.private(r.REMOTE_ID).strip(),
        "local": r.private(r.LOCAL_ID).strip(),
    }
    r.need(
        r.sha(ids["swiss"]) == r.PIN
        and ids["swiss"] != ids["local"]
        and re.fullmatch(rb"[a-f0-9]{64}", ids["local"]),
        "Unexpected recovery repository identity.",
    )
    files = {
        "RECOVER.txt": GUIDE.read_bytes(),
        "recovery.md": (r.PROJECT / "docs/recovery.md").read_bytes(),
        "requirements.txt": (r.PROJECT / "requirements.txt").read_bytes(),
        "git-refs": git("show-ref", "--head"),
        "swiss-repository": (r.SOURCE + "\n").encode(),
        "swiss-id": ids["swiss"] + b"\n",
        "local-id": ids["local"] + b"\n",
        "swiss-password": r.keyfile(r.SOURCE_PASSWORD),
        "local-password": r.keyfile(r.PASSWORD),
        "swiss-device.json": json.dumps(r.credentials(), sort_keys=True).encode(),
    }
    for name in ("host.url", "backup.url"):
        raw = r.private(r.HEARTBEATS / name)
        r.need(
            re.fullmatch(
                rb"https://(?:uptime\.betterstack\.com|incidents\.betterstack\.com|betteruptime\.com)/api/v1/heartbeat/[a-zA-Z0-9_-]{8,}",
                raw.strip(),
            ),
            "Unexpected heartbeat URL format.",
        )
        files[name] = raw
    r.need(
        files["host.url"].strip() != files["backup.url"].strip(),
        "Duplicate heartbeats.",
    )
    return files


def manifest(files: Mapping[str, bytes]) -> bytes:
    return "".join(f"{r.sha(files[name])}  {name}\n" for name in sorted(files)).encode()


def input_digest(files: Mapping[str, bytes]) -> str:
    """Ignore tracking refs that point into the archived local history."""
    refs = files["git-refs"].splitlines(keepends=True)
    local = []
    tracking = {}
    for line in refs:
        oid, name = line.split(b" ", 1)
        if name.startswith(b"refs/remotes/"):
            tracking[line] = oid
        else:
            local.append(b"^" + oid)
    if not tracking:
        return r.sha(manifest(files))

    # Use the captured object IDs so a concurrent push cannot change this view.
    revisions = b"\n".join([*tracking.values(), *local]) + b"\n"
    unique = set(git("rev-list", "--stdin", data=revisions).splitlines())
    stable = b"".join(
        line for line in refs if line not in tracking or tracking[line] in unique
    )
    return r.sha(manifest({**files, "git-refs": stable}))


def pack(files: Mapping[str, bytes]) -> bytes:
    bundle = git("bundle", "create", "-", "--all")
    git("bundle", "verify", "-", data=bundle)
    r.need(
        set(git("bundle", "list-heads", "-", data=bundle).splitlines())
        == set(files["git-refs"].splitlines()),
        "Git refs changed during bundle creation. Retry.",
    )
    payload = dict(files, **{"infrastructure.bundle": bundle})
    payload["SHA256SUMS"] = manifest(payload)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, raw in payload.items():
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            item.mode = 0o600
            item.mtime = int(time.time())
            archive.addfile(item, io.BytesIO(raw))
    return stream.getvalue()


def crypt(data: bytes, *, decrypt: bool = False) -> bytes:
    env = os.environ.copy()
    if sys.stdin.isatty():
        env["GPG_TTY"] = os.ttyname(sys.stdin.fileno())
    flags = (
        ["--decrypt"]
        if decrypt
        else [
            "--cipher-algo",
            "AES256",
            "--s2k-mode",
            "3",
            "--s2k-digest-algo",
            "SHA512",
            "--s2k-count",
            "65011712",
            "--symmetric",
        ]
    )
    proc = subprocess.run(
        [
            "/usr/bin/gpg",
            "--no-options",
            "--no-symkey-cache",
            "--pinentry-mode",
            "ask",
            "--output",
            "-",
            *flags,
        ],
        input=data,
        capture_output=True,
        check=False,
        timeout=300,
        env=env,
    )
    r.need(
        proc.returncode == 0 and proc.stdout,
        "GPG failed or was cancelled. No new kit was saved.",
    )
    return proc.stdout


class PriorKit(r.Problem):
    """Only the previous infrastructure revision needs refreshing."""


def check_kit() -> Path:
    r.need(INDEX.exists(), "Recovery kit not created yet. Run the kit command.")
    record = json.loads(r.private(INDEX))
    r.need(
        re.fullmatch(r"r14s-[0-9]{8}T[0-9]{6}Z\.tar\.gpg", record["name"]),
        "Invalid kit record.",
    )
    path = r.DATA / record["name"]
    r.need(
        path.is_file() and r.sha(r.private(path)) == record["encrypted"],
        "Encrypted kit missing or damaged.",
    )
    files = sources()
    # Older kits recorded the exact refs, including all tracking refs.
    if (
        record["inputs"] != r.sha(manifest(files))
        and record["inputs"] != input_digest(files)
    ):
        # A postponed refresh only applies if all credentials and other inputs still match.
        previous = "aed08179fe168321c070251095b2c575e847f100"
        current = git("rev-parse", "HEAD").decode().strip()
        r.need(
            files["git-refs"] == f"{current} HEAD\n{current} refs/heads/main\n".encode()
            and git("log", "-1", "--format=%P %s").decode().strip()
            == previous + " Schedule hourly r14s mail backups and verification",
            "Infrastructure history changed. Rebuild and redistribute the kit.",
        )
        files["git-refs"] = f"{previous} HEAD\n{previous} refs/heads/main\n".encode()
        if r.sha(manifest(files)) == record["inputs"]:
            raise PriorKit("The kit has the previous Git revision. Refresh it when ready.")
        raise r.Problem("Recovery materials changed. Rebuild and redistribute the kit.")
    return path


def save_kit(files: Mapping[str, bytes]) -> Path:
    inputs = input_digest(files)
    raw = pack(files)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = r.DATA / f"r14s-{stamp}.tar.gpg"
    encrypted = crypt(raw)
    print("Enter the same passphrase in GPG again to verify the kit.", flush=True)
    r.need(
        crypt(encrypted, decrypt=True) == raw,
        "Decryption did not reproduce the kit.",
    )
    r.need(input_digest(sources()) == inputs, "Inputs changed during encryption. Retry.")
    r.publish(path, encrypted)
    r.need(r.private(path) == encrypted, "Encrypted archive read-back failed.")
    record = {
        "name": path.name,
        "inputs": inputs,
        "encrypted": r.sha(encrypted),
    }
    r.publish(INDEX, json.dumps(record).encode(), replace=True)
    return check_kit()


def external_copy(path: Path) -> None:
    print("Optional extra copies. Supply an existing directory on a mounted drive.")
    print("Only the encrypted archive will be copied. Press Enter to finish.")
    while True:
        folder = input("Destination directory: ").strip()
        if not folder:
            return
        try:
            directory = Path(folder).expanduser().resolve(strict=True)
            if not directory.is_dir() or directory.stat().st_dev == path.stat().st_dev:
                print("Choose a directory on a different filesystem.")
                continue
            data = r.private(path)
            dest = directory / path.name
            with dest.open("xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            r.need(dest.read_bytes() == data, "Extra copy could not be verified.")
            print("Verified encrypted copy:", dest)
        except (OSError, r.Problem):
            print(
                "Could not save and verify this copy. Check the destination and available space."
            )


def kit() -> None:
    r.need(
        sys.stdin.isatty() and sys.stdout.isatty(), "Use an interactive local terminal."
    )
    files = sources()
    print(
        "Checking both repository passwords and IDs. No backup data will be changed.",
        flush=True,
    )
    r.check_local()
    r.check_source()
    print("Choose a unique passphrase in the GPG prompt.", flush=True)
    path = save_kit(files)
    print("Verified recovery kit:", path)
    print(
        "Save two independent copies, including one offline. Keep the passphrase separate."
    )
    external_copy(path)


def scheduled() -> None:
    problems = []
    reminder = None
    awaiting = (
        not INDEX.exists() and 0 <= time.time() - r.LOCAL_ID.stat().st_mtime < 3600
    )
    if awaiting:
        print("New installation. First encrypted kit is pending.")
    for operation in (r.sync,) if awaiting else (check_kit, r.sync):
        try:
            operation()
        except PriorKit as exc:
            reminder = str(exc)
        except r.Problem as exc:
            problems.append(str(exc))
        except Exception as exc:  # noqa: BLE001 - keep copying if the kit check fails
            problems.append(
                f"{operation.__name__} failed ({type(exc).__name__}). Check local files and connectivity."
            )
    if problems:
        message = " ".join(problems)
        subprocess.run(
            [
                "/usr/bin/notify-send",
                "--urgency=critical",
                "r14s recovery needs attention",
                message,
            ],
            capture_output=True,
            check=False,
            timeout=15,
        )
        raise r.Problem(message)
    if reminder:
        print(reminder)
        marker = r.DATA / "kit-reminder"
        if not marker.exists() or not 0 <= time.time() - marker.stat().st_mtime < 86400:
            notice = subprocess.run(
                ["/usr/bin/notify-send", "r14s recovery kit", reminder],
                capture_output=True, check=False, timeout=15,
            )
            if notice.returncode == 0:
                r.publish(marker, b"1\n", replace=True)
    elif not awaiting:
        print("Recovery kit is current.")


def main() -> None:
    mode = sys.argv[1:] or ["kit"]
    r.start(install=mode == ["initialize"])
    if mode == ["kit"]:
        kit()
    elif mode == ["scheduled"]:
        scheduled()
    elif mode == ["initialize"]:
        r.sync(install=True)
    elif mode == ["status"]:
        state = json.loads(r.private(r.CURRENT))
        r.check_local()
        print("Verified snapshots at last sync:", state["count"])
        print(
            "Last successful copy (UTC):",
            time.strftime("%F %T", time.gmtime(state["stamp"])),
        )
        print("Current encrypted kit:", check_kit())
    else:
        raise r.Problem("Use kit, status, scheduled or initialize.")


if __name__ == "__main__":
    try:
        main()
    except r.Problem as error:
        sys.exit(str(error))
    except (KeyboardInterrupt, EOFError):
        sys.exit("Stopped. Previously verified copies are unchanged.")
    except Exception as error:  # noqa: BLE001 - never log secrets in exception details
        sys.exit(
            f"Recovery task failed ({type(error).__name__}). No sensitive output displayed."
        )
