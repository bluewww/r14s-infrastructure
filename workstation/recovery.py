"""Run as the workstation user. Only the kit command asks for a passphrase."""

import getpass
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replica as r

INDEX = r.DATA / "kit.json"
GUIDE = r.PROJECT / "workstation/RECOVER.txt"


def git(*args, data=None):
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


def sources():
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


def manifest(files):
    return "".join(f"{r.sha(files[name])}  {name}\n" for name in sorted(files)).encode()


def pack(files):
    bundle = git("bundle", "create", "-", "--all")
    git("bundle", "verify", "-", data=bundle)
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


def crypt(data, password, decrypt=False):
    r.need(
        0 < len(password) <= 512
        and not any(c in password for c in (b"\n", b"\r", b"\0")),
        "Use a single-line passphrase of at most 512 bytes.",
    )
    with tempfile.TemporaryDirectory(prefix="r14s-gpg-", dir="/tmp") as home:
        rd, wr = os.pipe()
        try:
            with os.fdopen(wr, "wb") as pipe:
                pipe.write(password + b"\n")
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
                    "--homedir",
                    home,
                    "--batch",
                    "--no-tty",
                    "--no-symkey-cache",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    str(rd),
                    "--output",
                    "-",
                    *flags,
                ],
                input=data,
                pass_fds=(rd,),
                capture_output=True,
                check=False,
                timeout=90,
                env=r.BASE_ENV,
            )
            r.need(
                proc.returncode == 0 and proc.stdout,
                "GPG operation failed. No kit was published.",
            )
            return proc.stdout
        finally:
            os.close(rd)
            subprocess.run(
                ["/usr/bin/gpgconf", "--homedir", home, "--kill", "gpg-agent"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=10,
                env=r.BASE_ENV,
            )


def check_kit():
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
    r.need(
        r.sha(manifest(sources())) == record["inputs"],
        "Recovery materials changed. Rebuild and redistribute the kit.",
    )
    return path


def save_kit(files, first, second):
    raw = pack(files)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = r.DATA / f"r14s-{stamp}.tar.gpg"
    encrypted = crypt(raw, first)
    r.need(
        crypt(encrypted, second, decrypt=True) == raw,
        "Decryption did not reproduce the kit.",
    )
    r.need(sources() == files, "Inputs changed during encryption. Retry.")
    r.publish(path, encrypted)
    r.need(r.private(path) == encrypted, "Encrypted archive read-back failed.")
    record = {
        "name": path.name,
        "inputs": r.sha(manifest(files)),
        "encrypted": r.sha(encrypted),
    }
    r.publish(INDEX, json.dumps(record).encode(), replace=True)
    return check_kit()


def external_copy(path):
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


def kit():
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
    print("Use a unique passphrase, for example six randomly chosen words.")
    print("Keep it separately where you can reach it without r14s.ch.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("New recovery kit passphrase (hidden): ")
        r.need(
            len(first.strip()) >= 20,
            "Choose a longer passphrase of at least 20 characters.",
        )
        second = getpass.getpass("Repeat passphrase (hidden): ")
    r.need(first == second, "Passphrases differ. No kit created.")
    path = save_kit(files, first.encode(), second.encode())
    del first, second
    print("Verified recovery kit:", path)
    print(
        "Save two independent copies, including one offline. Keep the passphrase separate."
    )
    external_copy(path)


def scheduled():
    problems = []
    awaiting = (
        not INDEX.exists() and 0 <= time.time() - r.LOCAL_ID.stat().st_mtime < 3600
    )
    if awaiting:
        print("New installation. First encrypted kit is pending.")
    for operation in (r.sync,) if awaiting else (check_kit, r.sync):
        try:
            operation()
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
    if not awaiting:
        print("Recovery kit is current.")


def main():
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
