"""Exercise one update path per temporary boot of the restored VM."""

from __future__ import annotations

import io
import os
import re
import runpy
import subprocess
import sys
import time
from collections.abc import Collection, Mapping
from contextlib import redirect_stdout
from pathlib import Path
from typing import Never

HERE = Path("/run/drill")
sys.path.insert(0, str(HERE))
import transaction as tx
import live
import localmail
from candidate import FILES, PATHS


def say(message: str) -> None:
    print("RESULT " + message, flush=True)


def installed(expected: Mapping[str, bytes]) -> None:
    tx.need(tx.current() == expected, "Installed bytes differ")
    worker = runpy.run_path("/usr/local/lib/r14s-7b.py")
    worker["load_pins"]()
    for path, pin in worker["PINS"].items():
        tx.need(
            worker["matches"](Path(path), pin),
            "Unexpected configuration drift at " + path,
        )
    tx.need(worker["alias_check"](), "Alias check failed")
    report = runpy.run_path("/usr/local/lib/r14s-health.py")
    tx.need(
        list(report["events"]("host postfix/smtp[1]: fatal: test"))
        == ["postfix_fatal"],
        "Report parser failed",
    )


def delivery() -> None:
    subprocess.run([sys.executable, "-IB", "checks.py"], timeout=330, check=True)


def candidate() -> None:
    tx.need(tx.armed(), "Rollback was not armed")
    installed(FILES)
    parser = runpy.run_path("/usr/local/lib/r14s-health.py")["events"]
    tx.need(
        list(parser("host postfix/master[7]: fatal: test")) == ["postfix_fatal"],
        "Postfix master check failed",
    )


def wait_for_disconnect() -> Never:
    candidate()
    (HERE / "waiting").touch()
    if not os.read(0, 1):
        os._exit(1)
    raise RuntimeError("Unexpected client input")


def ssh(command: str) -> list[str]:
    return [
        "ip",
        "netns",
        "exec",
        "peer",
        "ssh",
        "-T",
        "-F",
        "/dev/null",
        "-i",
        str(HERE / "id"),
        "-oBatchMode=yes",
        "-oIdentitiesOnly=yes",
        "-oStrictHostKeyChecking=yes",
        "-oUserKnownHostsFile=/run/drill/known",
        "-oGlobalKnownHostsFile=/dev/null",
        "-oUpdateHostKeys=no",
        "bluew@192.0.2.1",
        "sudo -k -S -p '' /usr/bin/python3 -IB /run/drill/" + command,
    ]


def observe(changed: Collection[str]) -> None:
    raw = subprocess.check_output(
        ssh("probe.py"), input=(HERE / "password").read_bytes(), timeout=20
    )
    states = "".join("D" if name in changed else "=" for name in PATHS)
    tx.need(raw.strip() == b"R14S " + states.encode(), "Unexpected SSH audit result")
    say(f"SSH audit checked {len(PATHS)} paths. Expected differences {len(changed)}.")


def disconnect(before: Mapping[str, bytes]) -> None:
    command = ssh("rehearse.py child")
    ready = HERE / "waiting"
    with subprocess.Popen(command, stdin=subprocess.PIPE) as client:
        assert client.stdin is not None
        try:
            client.stdin.write((HERE / "password").read_bytes())
            client.stdin.flush()
            end = time.monotonic() + 20
            while not ready.exists() and time.monotonic() < end:
                tx.need(client.poll() is None, "Remote deployment exited early")
                time.sleep(0.1)
            pending = tx.receipt()
            if not ready.exists() or not pending or not pending.get("timer"):
                raise RuntimeError("No pending SSH deployment")
            unit = pending["timer"]
            tx.need(tx.current() == FILES, "No change before disconnect")
        finally:
            client.kill()
    end = time.monotonic() + 30
    while tx.armed() and time.monotonic() < end:
        time.sleep(0.25)
    tx.need(not tx.armed() and tx.current() == before, "Watchdog did not restore files")
    journal = subprocess.check_output(
        ["journalctl", "-b", "-q", "--no-pager", "-u", unit + ".service", "-o", "cat"]
    )
    tx.need(journal.strip(), "No watchdog service log")
    say("Dropped the SSH connection. Independent systemd timer restored the originals.")


def check_client() -> None:
    class Client(io.StringIO):
        def write(self, text: str, /) -> int:
            subject = re.search(r"^Subject  (r14s-9c-[0-9a-f]{16})$", text, re.M)
            if subject:
                subprocess.run(
                    [
                        "ip",
                        "netns",
                        "exec",
                        "peer",
                        sys.executable,
                        "-IB",
                        "client.py",
                        subject[1],
                    ],
                    check=True,
                    timeout=45,
                )
            return super().write(text)

    with redirect_stdout(Client()):
        live.verify_mail(
            dict(client_test=True, mail=(HERE / "aliascheck.py").read_text())
        )
    say("Client test verified a fresh IMAP login and authenticated alias delivery.")


def check_delivery_cleanup(data: live.MailData) -> None:
    def inbox() -> set[bytes]:
        return set(localmail.doveadm("search", "mailbox", "INBOX", "all").splitlines())

    original = inbox()
    tx.need(original, "Empty mailbox before local delivery")
    live.verify_mail(data)
    tx.need(inbox() == original, "Local test changed existing Inbox UIDs")
    say("Automatic test passed. All previous Inbox UIDs preserved.")


def run(case: str) -> None:
    tx.guard()
    before = {p: Path("/opt/rebuild/files" + p).read_bytes() for p in tx.FILES}
    tx.need(before != FILES, "A real file change is required")
    data: live.RollbackData = dict(
        engine=(HERE / "transaction.py").read_text(),
        revision="lab",
        mail=(HERE / "localmail.py").read_text(),
        client_test=False,
    )

    def recovery(pending: bool) -> None:
        live.verify_rollback(tx, data, before, FILES, pending=pending)
        say(
            "Rollback files and boot unit verified. Timer "
            + ("armed." if pending else "disarmed.")
        )

    if case.startswith("arm-"):
        installed(before)

        def poweroff() -> None:
            candidate()
            recovery(True)
            tx.write(tx.ROOT / "previous-boot", tx.BOOT_ID.read_bytes(), 0o600)
            if case == "arm-pending-boot":
                say("Update is pending. Powering down without confirmation.")
                os._exit(0)

        tx.need(tx.deploy(before, FILES, poweroff), "Expected update before reboot")
        tx.need(not tx.armed(), "Unexpected pending update")
        say("Committed the update before shutdown.")
        return

    if case.endswith("-boot"):
        tx.need(
            (tx.ROOT / "previous-boot").read_bytes() != tx.BOOT_ID.read_bytes(),
            "Boot ID unchanged",
        )
        tx.need(not tx.armed(), "Recovery still pending after boot")
        if case == "committed-boot":
            installed(FILES)
            recovery(False)
            tx.need(tx.rollback(), "Manual rollback after reboot failed")
            say("Confirmed change survived reboot. Manual rollback succeeded.")
        else:
            tx.need(not tx.receipt(), "Unconfirmed change survived reboot")
            say("Boot service restored the unconfirmed change before login.")
        installed(before)
        observe(())
        delivery()
        return

    installed(before)
    if case == "child":
        tx.deploy(before, FILES, wait_for_disconnect, seconds=12)
        raise RuntimeError("Expected interruption")
    if case == "deploy":

        def verify() -> None:
            candidate()
            observe(FILES)
            recovery(True)
            delivery()
            check_client()
            check_delivery_cleanup(data)
            recovery(True)

        tx.need(tx.deploy(before, FILES, verify), "No update applied")
        recovery(False)
        stamps = [Path(p).stat().st_ino for p in tx.FILES]

        def unexpected_probe() -> Never:
            raise RuntimeError("Retry requested another test message")

        tx.need(not tx.deploy(before, FILES, unexpected_probe), "Retry repeated update")
        tx.need(
            stamps == [Path(p).stat().st_ino for p in tx.FILES], "Retry rewrote files"
        )
        installed(FILES)
        recovery(False)
        say("Live update passed. Repeating it changed no files.")
    else:
        if case == "rollback":
            tx.need(tx.deploy(before, FILES, candidate), "No update applied")
            tx.need(tx.rollback() and not tx.rollback(), "Manual rollback failed")
            say("Manual rollback restored the originals. Second rollback did nothing.")
        elif case == "failure":

            def reject() -> None:
                candidate()
                recovery(True)
                wrong = {**before, tx.FILES[0]: b"wrong original"}
                live.verify_rollback(tx, data, wrong, FILES, pending=True)

            try:
                tx.deploy(before, FILES, reject)
            except RuntimeError as exc:
                if str(exc) != "Saved rollback material differs from this release":
                    raise
                say("Wrong expected rollback copy prevented confirmation.")
            else:
                raise RuntimeError("Failed verification was accepted")
        elif case == "disconnect":
            disconnect(before)
        else:
            raise ValueError("Unknown rehearsal")
        installed(before)
        observe(())
        say("Original bytes, ownership, modes, aliases and checksums verified.")
        delivery()
    tx.need(not tx.armed(), "Rollback still armed")


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except Exception as exc:
        import traceback

        frame = traceback.extract_tb(exc.__traceback__)[-1]
        say(
            f"Rehearsal failed in {Path(frame.filename).name} line {frame.lineno} {type(exc).__name__}"
        )
        raise
