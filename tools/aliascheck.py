"""Confirm one authenticated alias submission and a fresh IMAP login."""

import os
import re
import secrets
import stat
import subprocess
import time
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path

MAIL_LOG = Path("/var/log/mail.log")


def evidence(log):
    imap = False
    clients, ids, sent = {}, {}, set()
    for line in log.splitlines():
        if re.search(
            r" dovecot(?:\[\d+\])?: imap-login: Login: user=<bluew(?:@r14s\.ch)?>,.*\bTLS\b",
            line,
            re.I,
        ):
            imap = True
        hit = re.search(
            r" postfix/(smtps/smtpd|submission/smtpd|qmgr|cleanup)\[\d+\]: ([A-Za-z0-9]+): (.*)",
            line,
        )
        if not hit:
            continue
        service, key, msg = hit.groups()
        if service.endswith("/smtpd"):
            if re.match(
                r"client=.*\bsasl_username=bluew(?:@r14s\.ch)?(?:,|\s|$)", msg, re.I
            ):
                clients[key] = 465 if service.startswith("smtps") else 587
        elif service == "cleanup":
            mid = re.match(r"message-id=(<[^<>\s]+>)", msg, re.I)
            if mid:
                ids[key] = mid[1]
        elif re.match(
            r"from=<(?:bluew|balasr)@r14s\.ch>, size=\d+, nrcpt=1\b", msg, re.I
        ):
            sent.add(key)
    return imap, {ids[k]: clients[k] for k in sent & clients.keys() & ids.keys()}


def delivered(subject, submitted, timeout):
    raw = subprocess.check_output(
        [
            "/usr/bin/doveadm",
            "fetch",
            "-u",
            "bluew",
            "hdr",
            "mailbox",
            "INBOX",
            "savedsince",
            "1h",
            "HEADER",
            "Subject",
            subject,
        ],
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    )
    raw = re.sub(rb"^hdr:[ \t]*(?:\r?\n)?", b"", raw, count=1)
    msg = BytesHeaderParser(policy=policy.default).parsebytes(raw)
    if msg.get_all("Subject") != [subject] or len(msg.get_all("Message-ID", [])) != 1:
        return None
    for field, address in (("From", "balasr@r14s.ch"), ("To", "bluew@r14s.ch")):
        if len(msg.get_all(field, [])) != 1 or [
            a.addr_spec.lower() for a in msg[field].addresses
        ] != [address]:
            raise RuntimeError("Unexpected address in alias test")
    return submitted.get(str(msg["Message-ID"]).strip())


def verify_client():
    subject = "r14s-9c-" + secrets.token_hex(8)
    try:
        with MAIL_LOG.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o002:
                raise RuntimeError("Unsafe mail log")
            stream.seek(0, os.SEEK_END)
            print(
                "\nQuit and reopen your mail client now. Send one message within six minutes."
                "\nFrom     balasr@r14s.ch\nTo       bluew@r14s.ch\nSubject  "
                + subject
                + "\nLeave it in INBOX. The check runs automatically.",
                flush=True,
            )
            deadline = time.monotonic() + 360
            log = b""
            while (remaining := deadline - time.monotonic()) > 0:
                if (
                    not os.path.samestat(info, MAIL_LOG.stat())
                    or MAIL_LOG.stat().st_size < stream.tell()
                ):
                    raise RuntimeError("Mail log rotated during the test")
                log += stream.read(2**20)
                if len(log) >= 8 * 2**20:
                    raise RuntimeError("Mail log too busy to verify")
                imap, submitted = evidence(log.decode(errors="replace"))
                if imap and submitted:
                    port = delivered(subject, submitted, min(remaining, 15))
                    if port:
                        print(
                            f"Fresh TLS IMAP login, authenticated submission on {port} and alias delivery to INBOX verified.",
                            flush=True,
                        )
                        return
                time.sleep(min(remaining, 3))
    except (OSError, subprocess.SubprocessError, ValueError):
        raise RuntimeError("Could not verify the mail test") from None
    raise RuntimeError(
        "Missing fresh IMAP login or verified alias delivery within six minutes"
    )
