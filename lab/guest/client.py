"""Test access and mail delivery from a separate network namespace in the VM."""

import http.client
import imaplib
import json
import re
import secrets
import smtplib
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import SMTP, default
from email.utils import formatdate, parseaddr
from pathlib import Path
from typing import NamedTuple

if socket.gethostname() != "r14s-lab" or Path.cwd() != Path("/run/drill"):
    raise SystemExit("Run inside the offline guest")

server = "192.0.2.1"
peer = "192.0.2.2"
domain = "r14s.ch"
host = "mail." + domain
primary = "bluew@" + domain
source = "mx.receiver.test"
testfrom = "sender@receiver.test"
ctx = ssl.create_default_context()
password = Path("password").read_text().strip()
senders = json.loads(Path("senders").read_bytes())
addresses = json.loads(Path("recipients").read_bytes())
token = secrets.token_hex(8)
stage = "setup"


class Receipt(NamedTuple):
    subject: str
    envelope: str
    tls: bool
    author: str
    dkim: bool
    private: bool


receipts = []


class TestFailure(Exception):
    pass


def say(text: str) -> None:
    print("RESULT " + text, flush=True)


def check(ok: object, desc: str) -> None:
    if not ok:
        raise TestFailure(desc)


def proc(
    args: list[str], *, input: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        args, check=False, capture_output=True, timeout=20, input=input
    )


class Sink(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.connection.settimeout(30)

        def reply(line: bytes) -> None:
            self.connection.sendall(line + b"\r\n")

        reply(b"220 mx.receiver.test ESMTP")
        tls = False
        sender = None
        while True:
            line = self.rfile.readline(12288)
            if not line:
                break
            verb = line.split()[0].upper()
            if verb in (b"EHLO", b"HELO"):
                reply(b"250-mx.receiver.test")
                if not tls:
                    reply(b"250-STARTTLS")
                reply(b"250 8BITMIME")
            elif verb == b"STARTTLS" and not tls:
                reply(b"220 Ready")
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                c.load_cert_chain("sink.crt", "sink.key")
                self.connection = c.wrap_socket(self.connection, server_side=True)
                self.rfile = self.connection.makefile("rb")
                tls = True
            elif verb in (b"MAIL", b"RCPT"):
                match = re.search(rb"<([^>]*)>", line)
                if match is None:
                    reply(b"501 Invalid address")
                elif verb == b"MAIL":
                    sender = match[1].decode()
                    reply(b"250 OK")
                elif match[1] == b"capture@receiver.test":
                    reply(b"250 Accepted")
                else:
                    reply(b"550 Address rejected")
            elif verb == b"DATA":
                if sender is None:
                    reply(b"503 Expected MAIL")
                    continue
                reply(b"354 Ready")
                data = []
                for _ in range(500):
                    part = self.rfile.readline(12288)
                    if not part:
                        return
                    if part == b".\r\n":
                        break
                    data.append(part[1:] if part.startswith(b"..") else part)
                raw = b"".join(data)
                msg = BytesParser(policy=default).parsebytes(raw)
                label = str(msg["Subject"])
                if re.fullmatch(token + r"-out-[0-9]+", label):
                    path = Path(label + ".eml")
                    path.write_bytes(raw)
                    receipts.append(
                        Receipt(
                            label,
                            sender,
                            tls,
                            parseaddr(str(msg["From"]))[1],
                            bool(msg["DKIM-Signature"]),
                            msg.get("X-Originating-IP") is None
                            and peer.encode() not in raw.split(b"\r\n\r\n")[0],
                        )
                    )
                sender = None
                reply(b"250 Accepted")
            elif verb == b"QUIT":
                reply(b"221 Bye")
                return
            elif verb in (b"RSET", b"NOOP"):
                if verb == b"RSET":
                    sender = None
                reply(b"250 OK")
            else:
                reply(b"502 Unavailable")


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def access() -> None:
    global stage
    stage = "ssh"
    cfg = [
        "-F",
        "/dev/null",
        "-i",
        "/run/drill/id",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=/run/drill/known",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "ConnectTimeout=7",
    ]
    target = "bluew@" + server
    login = proc(["ssh", *cfg, target, "id -un"])
    check(login.returncode == 0 and login.stdout.strip() == b"bluew", "key login")
    test = proc(
        ["ssh", *cfg, target, 'sudo -S -k -p "" /usr/bin/id -u'],
        input=password.encode() + b"\n",
    )
    check(test.returncode == 0 and test.stdout.strip() == b"0", "sudo")
    test = proc(["ssh", "-vv", *cfg, "root@" + server, "true"])
    check(test.returncode == 255 and b"Permission denied" in test.stderr, "root denial")
    advertised = proc(
        ["ssh", "-vv", *cfg, "-o", "PubkeyAuthentication=no", target, "true"]
    )
    methods = re.findall(
        rb"Authentications that can continue: (\S+)", advertised.stderr
    )
    check(
        advertised.returncode == 255 and methods and set(methods) == {b"publickey"},
        "password denial",
    )
    sftp = proc(["sftp", "-b", "-", *cfg, target], input=b"pwd\nquit\n")
    check(sftp.returncode == 0 and b"/home/bluew" in sftp.stdout, "SFTP")
    say(
        "SSH key, pinned host identity, sudo and SFTP passed. Root rejected. Public key only."
    )
    stage = "web"
    for name, port, header, path, status in [
        (domain, 80, domain, "/", 301),
        (domain, 80, "unlisted.test", "/", 404),
        (domain, 443, domain, "/", 200),
        (host, 443, host, "/", 404),
        (
            "mta-sts." + domain,
            443,
            "mta-sts." + domain,
            "/.well-known/mta-sts.txt",
            200,
        ),
    ]:
        c = (
            http.client.HTTPSConnection(name, timeout=8, context=ctx)
            if port == 443
            else http.client.HTTPConnection(name, timeout=8)
        )
        c.request("GET", path, headers={"Host": header})
        r = c.getresponse()
        content = r.read(16384)
        check(r.status == status, "web status " + str(r.status))
        check(
            r.getheader("X-Content-Type-Options") == "nosniff"
            and r.getheader("Referrer-Policy") == "strict-origin-when-cross-origin"
            and "/" not in r.getheader("Server", ""),
            "web headers",
        )
        if name.startswith("mta-sts."):
            check(
                content.splitlines()
                == [
                    b"version: STSv1",
                    b"mode: testing",
                    b"mx: mail.r14s.ch",
                    b"max_age: 86400",
                ],
                "policy",
            )
        c.close()
    say(
        "HTTP routing, web security headers, three HTTPS identities and MTA-STS testing policy passed."
    )
    for port in [783, 12301]:
        try:
            socket.create_connection((server, port), timeout=1).close()
        except OSError:
            continue
        raise TestFailure("Internal port exposed")
    say("Spam and signing ports unreachable from peer.")


def imap(port: int) -> imaplib.IMAP4:
    if port == 143:
        client = imaplib.IMAP4(host, timeout=10)
        check(
            "STARTTLS" in client.capabilities
            and "LOGINDISABLED" in client.capabilities,
            "143 before TLS",
        )
        client.starttls(ctx)
    else:
        client = imaplib.IMAP4_SSL(host, ssl_context=ctx, timeout=10)
    check(
        client.login("bluew" if port == 993 else primary, password)[0] == "OK",
        "IMAP auth",
    )
    return client


def read_existing() -> None:
    global stage
    expected = int(Path("inbox-count").read_text())
    for port in (993, 143):
        stage = "IMAP " + str(port)
        with imap(port) as c:
            for folder in ("Drafts", "Sent", "Trash", "Junk", "INBOX"):
                r, rows = c.select(folder, readonly=True)
                check(r == "OK", "folder " + folder)
            if rows[0] is None:
                raise TestFailure("Missing Inbox count")
            n = int(rows[0])
            check(
                n == expected and n > 0, f"Inbox has {n} messages, expected {expected}"
            )
            for seq in ("1", str(n)):
                r, a = c.fetch(seq, "(UID RFC822.SIZE BODY.PEEK[]<0.64>)")
                check(
                    r == "OK" and isinstance(a[0], tuple) and len(a[0][1]) > 0,
                    "old mail read",
                )
    say(
        f"IMAP logins passed on 993 and 143. Read five folders and sampled the first and last of {expected} Inbox messages."
    )


def smtp(port: int) -> smtplib.SMTP:
    if port == 465:
        c = smtplib.SMTP_SSL(host, port, local_hostname=source, timeout=18, context=ctx)
    else:
        c = smtplib.SMTP(host, port, local_hostname=source, timeout=18)
        check(
            c.ehlo()[0] == 250 and c.has_extn("starttls") and not c.has_extn("auth"),
            "pre TLS",
        )
        c.starttls(context=ctx)
    check(
        c.ehlo()[0] == 250
        and (port != 25) == c.has_extn("auth")
        and not c.has_extn("vrfy"),
        "post TLS",
    )
    return c


def policy() -> None:
    global stage
    stage = "SMTP 25"
    with smtp(25) as c:
        check(c.mail(testfrom)[0] == 250, "MAIL sender")
        code, reason = c.rcpt("capture@receiver.test")
        check(code in (550, 554) and b"relay" in reason.lower(), "relay " + str(code))
        c.rset()
        c.mail(primary)
        code, reason = c.rcpt(primary)
        check(
            code in (553, 554) and b"sender address rejected" in reason.lower(),
            "spoof " + str(code),
        )
        c.rset()
        c.mail(testfrom)
        for addr in addresses:
            code, _ = c.rcpt(addr)
            check(code == 250, "RCPT lookup " + str(code))
        c.rset()
    say(
        f"Port 25 has no AUTH. Postfix refused relay and spoofing and accepted all {len(addresses)} delivery aliases."
    )
    for port in [465, 587]:
        stage = "SMTP policy " + str(port)
        with smtp(port) as c:
            code, _ = c.mail(primary)
            if code == 250:
                code, _ = c.rcpt(primary)
            check(code in (530, 554), "no auth " + str(code))
            c.rset()
            check(c.login("bluew", password)[0] == 235, "login")
            code, _ = c.mail("not-approved@r14s.ch")
            if port == 587:
                if code == 250:
                    code, _ = c.rcpt(primary)
                check(code in (553, 554), "unauthorized sender " + str(code))
            else:
                if code == 250:
                    code, reason = c.rcpt(primary)
                check(code == 250, "465 unexpected sender policy")
                say(
                    "Port 465 accepted the sender mismatch through RCPT TO. Reset before DATA."
                )
            c.rset()
    say("Both submission ports require login. 587 refused unauthorized sender.")


def message(label: str, sender: str, address: str, spam: bool = False) -> bytes:
    msg = EmailMessage(policy=SMTP)
    msg["From"] = sender
    msg["To"] = address
    msg["Date"] = formatdate(localtime=False)
    msg["Subject"] = label
    msg["Message-ID"] = (
        "<" + label + "@" + ("receiver.test" if sender == testfrom else domain) + ">"
    )
    msg["X-Originating-IP"] = "[192.0.2.2]"
    body = (
        "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
        if spam
        else "This is an isolated mail delivery check. " + label
    )
    msg.set_content(body, cte="7bit")
    return msg.as_bytes()


def deliver() -> None:
    global stage
    expected = {}
    sent = {}
    for port in (587, 465):
        stage = "deliver " + str(port)
        with smtp(port) as c:
            c.login("bluew", password)
            for sender in senders:
                subject = token + "-out-" + str(len(sent))
                check(
                    not c.sendmail(
                        sender,
                        [primary, "capture@receiver.test"],
                        message(subject, sender, primary),
                    ),
                    "submission refused",
                )
                expected[subject] = (sender, primary, "INBOX")
                sent[subject] = sender
        say(f"Port {port} accepted mail from all {len(senders)} authorized senders.")
    stage = "Inbound mail"
    inbound = sorted(set(addresses + [primary]))
    with smtp(25) as c:
        for i, addr in enumerate(inbound + [primary]):
            spam = i == len(inbound)
            subject = token + "-in-" + str(i)
            check(
                not c.sendmail(
                    testfrom, [addr], message(subject, testfrom, addr, spam)
                ),
                "incoming refused",
            )
            expected[subject] = (testfrom, addr, "Junk" if spam else "INBOX")
    say(
        f"Sent clean mail to {len(inbound)} addresses on port 25 and one spam test to the primary address."
    )
    stage = "Delivery checks"
    end = time.monotonic() + 65
    found = {}
    with imap(993) as c:
        while time.monotonic() < end:
            for folder in ("INBOX", "Junk"):
                c.select(folder, readonly=True)
                res, a = c.uid("search", "HEADER", "Subject", token)
                check(res == "OK", "search")
                for uid in a[0].split():
                    if (folder, uid) in found:
                        continue
                    res, rows = c.uid("fetch", uid, "(BODY.PEEK[])")
                    check(res == "OK", "fetch")
                    msg = BytesParser(policy=default).parsebytes(rows[0][1])
                    subject = str(msg["Subject"])
                    if subject not in expected:
                        continue
                    sender, addr, dest = expected[subject]
                    check(
                        parseaddr(str(msg["From"]))[1] == sender
                        and parseaddr(str(msg["To"]))[1] == addr,
                        "delivered headers",
                    )
                    if dest == "INBOX":
                        body = msg.get_body()
                        check(
                            body is not None and subject in body.get_content(), "body"
                        )
                    found[folder, uid] = subject
            if len(found) >= len(expected) and len(receipts) >= len(sent):
                break
            time.sleep(1)
    clean = sum(
        expected[subject][-1] == folder == "INBOX"
        for (folder, _), subject in found.items()
    )
    junk = sum(
        expected[subject][-1] == folder == "Junk"
        for (folder, _), subject in found.items()
    )
    say(
        f"IMAP clean Inbox {clean} of {len(expected) - 1}, spam in Junk {junk} of 1, peer receipts {len(receipts)} of {len(sent)}."
    )
    check(
        len(found) == len(expected)
        and set(found.values()) == set(expected)
        and clean == len(expected) - 1
        and junk == 1,
        "Delivery mismatch",
    )
    check(
        len(receipts) == len(sent) and {r.subject for r in receipts} == set(sent),
        "peer counts",
    )
    for r in receipts:
        check(r.envelope == sent[r.subject] == r.author, "outbound sender mismatch")
        check(r.tls, "missing TLS")
        check(r.dkim, "missing DKIM signature")
        check(r.private, "exposed client address")
    say(
        "All outbound copies used TLS and DKIM. Sender headers matched envelopes. No client IP found."
    )


try:
    check(
        not subprocess.check_output(["ip", "route", "show", "default"])
        and not subprocess.check_output(["ip", "-6", "route", "show", "default"])
        and all(
            socket.gethostbyname(name) == server
            for name in (domain, host, "mta-sts." + domain)
        ),
        "client routing",
    )
    if len(sys.argv) == 2:
        subject = sys.argv[1]
        check(re.fullmatch(r"r14s-9c-[0-9a-f]{16}", subject), "client test subject")
        alias = "balasr@" + domain
        with imap(993), smtp(587) as client:
            client.login("bluew", password)
            client.sendmail(alias, [primary], message(subject, alias, primary))
        sys.exit(0)
    with Listener((peer, 25), Sink) as sink:
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        access()
        read_existing()
        policy()
        deliver()
except TestFailure as e:
    say(f"Failed during {stage}. {e}")
    sys.exit(1)
except (
    OSError,
    http.client.HTTPException,
    subprocess.SubprocessError,
    imaplib.IMAP4.error,
) as e:
    say(f"Failed during {stage}. {type(e).__name__}")
    sys.exit(1)
