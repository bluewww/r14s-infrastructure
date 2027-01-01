"""Send one local probe and expunge only the verified INBOX copy."""

import re
import secrets
import subprocess
import time
from email import policy
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.utils import formatdate

SENDER = "balasr@r14s.ch"
RECIPIENT = "bluew@r14s.ch"


def doveadm(action, *args):
    try:
        return subprocess.check_output(
            ["/usr/bin/doveadm", action, "-u", "bluew", *args],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError(f"Local test failed during doveadm {action}") from None


def submit(message):
    try:
        subprocess.run(
            ["/usr/sbin/sendmail", "-i", "-f", SENDER, RECIPIENT],
            input=message.as_bytes(),
            user="bluew",
            group="bluew",
            extra_groups=[],
            cwd="/",
            env={"HOME": "/home/bluew", "PATH": "/usr/bin:/bin:/usr/sbin"},
            capture_output=True,
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Local submission failed. No retry sent.") from None


def verify_local():
    msg = EmailMessage()
    msg["From"] = SENDER
    msg["To"] = RECIPIENT
    msg["Date"] = formatdate()
    msg["Subject"] = "r14s.ch deployment test"
    msg["Message-ID"] = f"<deploy-{secrets.token_hex(16)}@r14s.ch>"
    msg["X-R14s-Probe"] = secrets.token_hex(16)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content("Automatic local mail delivery check. No reply needed.")

    query = (
        "mailbox",
        "INBOX",
        "header",
        "Message-ID",
        str(msg["Message-ID"]),
        "header",
        "X-R14s-Probe",
        str(msg["X-R14s-Probe"]),
    )
    if doveadm("search", *query).strip():
        raise RuntimeError("Test identifiers already exist. No message sent.")
    submit(msg)
    deadline = time.monotonic() + 90
    while not (row := doveadm("search", *query).strip()):
        if time.monotonic() >= deadline:
            raise RuntimeError("Delivery timed out. No retry or deletion attempted.")
        time.sleep(2)
    match = re.fullmatch(rb"([a-fA-F0-9]{32})[ \t]+([1-9][0-9]{0,9})", row)
    if not match or int(match[2]) > 4294967295:
        raise RuntimeError("Ambiguous test delivery. No messages removed.")

    selector = (*query, "mailbox-guid", match[1].decode(), "uid", match[2].decode())
    raw = doveadm("fetch", "hdr", *selector)
    raw = re.sub(rb"^hdr:[ \t]*(?:\r?\n)?", b"", raw, count=1)
    received = BytesHeaderParser(policy=policy.default).parsebytes(raw)
    for name in (
        "Message-ID",
        "X-R14s-Probe",
        "Subject",
        "Auto-Submitted",
        "From",
        "To",
    ):
        if received.get_all(name) != [msg[name]]:
            raise RuntimeError(f"Unexpected {name} on test. No messages removed.")
    signed = any(
        re.search(r"(?:^|;)\s*d=r14s\.ch\s*(?:;|$)", str(value), re.I)
        and re.search(r"(?:^|;)\s*s=mail\s*(?:;|$)", str(value), re.I)
        for value in received.get_all("DKIM-Signature", [])
    )
    if doveadm("search", *query).strip() != row:
        raise RuntimeError("Test message changed. No messages removed.")
    doveadm("expunge", *selector)
    if doveadm("search", *query).strip():
        raise RuntimeError("Could not confirm test cleanup.")
    if not signed:
        raise RuntimeError("Test removed, but the expected DKIM signature was missing.")
    print("Local alias delivered with DKIM header. Test message removed.", flush=True)
