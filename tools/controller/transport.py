"""Run the deployment over SSH. Only the remote terminal handles sudo."""

import http.client
import imaplib
import os
import re
import select
import shlex
import smtplib
import ssl
import subprocess
import sys
import time
from pathlib import Path

HOST = "mail.r14s.ch"
USER = "bluew@r14s.ch"
SSH = [
    "/usr/bin/ssh",
    "-F",
    "/dev/null",
    "-i",
    str(Path.home() / ".ssh/key-r14s"),
    "-oBatchMode=yes",
    "-oIdentitiesOnly=yes",
    "-oStrictHostKeyChecking=yes",
    "-oUpdateHostKeys=no",
    "-oControlPath=none",
    "-oControlMaster=no",
    "-oClearAllForwardings=yes",
    "-oForwardAgent=no",
    "-oForwardX11=no",
    "-oConnectTimeout=10",
    "-oServerAliveInterval=15",
    "-oServerAliveCountMax=3",
]

DISCOVER = """
import os, pwd, socket, subprocess
from pathlib import Path
if os.getuid() != pwd.getpwnam("bluew").pw_uid or socket.gethostname() != "trashbox":
    raise SystemExit(1)
for row in Path("/etc/postfix/virtual").read_text().splitlines():
    fields = row.partition("#")[0].split()
    if len(fields) == 2 and fields[1] == "bluew":
        p = subprocess.run(["/usr/sbin/postmap", "-q", fields[0], "pcre:/etc/postfix/login_maps.pcre"],
                           capture_output=True, timeout=5)
        if p.returncode not in (0, 1):
            raise SystemExit(1)
        if p.stdout.strip() == b"bluew":
            print(fields[0])
"""

CONFIRM = r"""
import os, pwd, socket, struct, sys
if os.getuid() != pwd.getpwnam("bluew").pw_uid or socket.gethostname() != "trashbox":
    raise SystemExit(1)
token = sys.argv[1]
code = ("final-" + token + "\n").encode()
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(12)
    conn.connect("/run/r14s-9c-" + token + ".sock")
    if struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]:
        raise SystemExit(1)
    with conn.makefile("rb") as reader:
        if reader.readline(120) != b"READY-" + code:
            raise SystemExit(1)
        sys.stdout.buffer.write(b"READY-" + code)
        sys.stdout.buffer.flush()
        if sys.stdin.buffer.readline(120) != b"OK-" + code:
            raise SystemExit(1)
        conn.sendall(b"OK-" + code)
        if reader.readline(120) != b"ACK-" + code:
            raise SystemExit(1)
"""


def require(ok: object, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def session(source: str, *args: str) -> list[str]:
    command = shlex.join(["/usr/bin/python3", "-IBu", "-c", source, *args])
    return [*SSH, "-T", USER, command]


def smtp(port: int, senders: set[str]) -> None:
    ctx = ssl.create_default_context()
    if port == 465:
        client = smtplib.SMTP_SSL(
            HOST, port, context=ctx, local_hostname="r14s.ch", timeout=6
        )
    else:
        client = smtplib.SMTP(HOST, port, local_hostname="r14s.ch", timeout=6)
    with client:
        if port != 465:
            require(
                client.ehlo()[0] == 250
                and client.has_extn("starttls")
                and not client.has_extn("auth"),
                "Unexpected plaintext SMTP policy",
            )
            client.starttls(context=ctx)
        require(
            client.ehlo()[0] == 250 and not client.has_extn("vrfy"), "Unexpected EHLO"
        )
        if port == 25:
            require(not client.has_extn("auth"), "AUTH on port 25")
            require(client.mail("")[0] == 250, "Bounce sender refused")
            roles = {
                name + "@r14s.ch"
                for name in ("dmarc", "tlsrpt", "security", "abuse", "postmaster")
            }
            for addr in sorted(roles | senders | {USER}):
                require(client.rcpt(addr)[0] == 250, "Incoming recipient refused")
            require(
                client.rset()[0] == 250 and client.mail(USER)[0] == 250,
                "SMTP reset or MAIL failed",
            )
            code, reason = client.rcpt(USER)
            require(
                code in (553, 554) and b"sender address rejected" in reason.lower(),
                "Local sender protection",
            )
        else:
            methods = client.esmtp_features.get("auth", "").upper().split()
            require({"PLAIN", "LOGIN"} <= set(methods), "Submission AUTH options")
            if port == 465:
                for sender in ("postmaster@mail.r14s.ch", ""):
                    require(
                        client.mail(sender)[0] == 530 and client.rset()[0] == 250,
                        "Port 465 accepted unauthenticated MAIL",
                    )
                return
            require(
                client.mail("postmaster@mail.r14s.ch")[0] == 250
                and client.rcpt(USER)[0] in (530, 554),
                "Unexpected 587 policy",
            )
        require(client.rset()[0] == 250, "SMTP reset failed")


def imap(port: int) -> None:
    ctx = ssl.create_default_context()
    if port == 993:
        client = imaplib.IMAP4_SSL(HOST, port, ssl_context=ctx, timeout=6)
    else:
        client = imaplib.IMAP4(HOST, port, timeout=6)
    with client:
        if port == 143:
            require(
                {"LOGINDISABLED", "STARTTLS"} <= set(client.capabilities),
                "IMAP STARTTLS",
            )
            client.starttls(ctx)
        require(client.capability()[0] == "OK", "IMAP capabilities")


def web() -> None:
    for host, port, header, status in (
        ("r14s.ch", 443, "r14s.ch", 200),
        (HOST, 443, HOST, 404),
        ("r14s.ch", 80, "r14s.ch", 301),
        ("r14s.ch", 80, "r14s-check.invalid", 404),
        ("mta-sts.r14s.ch", 443, "mta-sts.r14s.ch", 200),
    ):
        cls = http.client.HTTPSConnection if port == 443 else http.client.HTTPConnection
        connection = cls(host, port, timeout=7)
        sts = host == "mta-sts.r14s.ch"
        try:
            connection.request(
                "GET",
                "/.well-known/mta-sts.txt" if sts else "/",
                headers={"Host": header, "Connection": "close"},
            )
            reply = connection.getresponse()
            require(reply.status == status, "HTTP routing failed")
            if sts:
                require(
                    reply.getheader("Content-Type", "").split(";", 1)[0].strip()
                    == "text/plain"
                    and reply.read(512)
                    == b"version: STSv1\r\nmode: testing\r\nmx: mail.r14s.ch\r\nmax_age: 86400\r\n",
                    "MTA-STS policy changed",
                )
            else:
                require(
                    "/" not in reply.getheader("Server", "")
                    and reply.getheader("X-Content-Type-Options") == "nosniff"
                    and reply.getheader("Referrer-Policy")
                    == "strict-origin-when-cross-origin",
                    "Unexpected web headers",
                )
        finally:
            connection.close()


def preflight() -> None:
    result = subprocess.run(
        session(DISCOVER), stdin=subprocess.DEVNULL, capture_output=True, timeout=25
    )
    senders = set(result.stdout.decode().splitlines())
    require(
        result.returncode == 0
        and len(senders) == 4
        and "balasr@r14s.ch" in senders
        and all(re.fullmatch(r"[a-zA-Z0-9+._-]+@r14s\.ch", addr) for addr in senders),
        "Fresh SSH login or sender map check failed",
    )
    for port in (25, 465, 587, 993, 143):
        for attempt in range(2):
            try:
                if port in (993, 143):
                    imap(port)
                else:
                    smtp(port, senders)
                break
            except (OSError, imaplib.IMAP4.error, RuntimeError, ValueError):
                if attempt:
                    raise RuntimeError(f"Mail check failed on port {port}") from None
                time.sleep(2)
    web()
    print(
        "Fresh SSH, mail ports, four sender aliases, HTTPS and MTA-STS passed.",
        end="\r\n",
        flush=True,
    )


def checkpoint(token: str) -> None:
    code = ("final-" + token + "\n").encode()
    with subprocess.Popen(
        session(CONFIRM, token), stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as peer:
        assert peer.stdin is not None and peer.stdout is not None
        try:
            require(
                select.select([peer.stdout], [], [], 20)[0]
                and peer.stdout.readline(120) == b"READY-" + code,
                "SSH checkpoint failed",
            )
            preflight()
            peer.stdin.write(b"OK-" + code)
            peer.stdin.flush()
            require(peer.wait(timeout=20) == 0, "Missing checkpoint acknowledgement")
        finally:
            if peer.poll() is None:
                peer.stdin.close()
                try:
                    peer.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    peer.kill()


def launch(command: str, token: str, undo: bool) -> None:
    require(sys.stdin.isatty() and os.getuid() != 0, "Run as bluew in a terminal")
    require(re.fullmatch("[0-9a-f]{32}", token), "Invalid checkpoint token")
    args = [*SSH, "-tt", USER, command]
    if undo:
        require(subprocess.call(args) == 0, "Remote rollback failed")
        print(
            "Remote rollback returned successfully. Checking public services.",
            flush=True,
        )
        preflight()
        return
    marker = b"CHECK-final-" + token.encode() + b"\n"
    confirmed = False
    pending = b""
    with subprocess.Popen(args, stdout=subprocess.PIPE) as remote:
        assert remote.stdout is not None
        while block := os.read(remote.stdout.fileno(), 8192):
            sys.stdout.buffer.write(block)
            sys.stdout.buffer.flush()
            pending = (pending + block.replace(b"\r", b""))[-16384:]
            if marker in pending:
                require(not confirmed, "Repeated checkpoint")
                checkpoint(token)
                pending = b""
                confirmed = True
        require(
            remote.wait() == 0 and confirmed,
            "Deployment unconfirmed. Check the rollback record.",
        )
