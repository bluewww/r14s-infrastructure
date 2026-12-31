"""Run without root or access to private keys. Return only fixed labels and public certificate fingerprints."""

import hashlib
import http.client
import imaplib
import json
import os
import smtplib
import socket
import ssl
import subprocess
import time

MX = "mail.r14s.ch"
STS = "mta-sts.r14s.ch"
DOMAIN = "r14s.ch"
IP = "107.173.250.218"
DKIM = "mail._domainkey.r14s.ch"
KEY_HASH = "a574977957e043ef8eb3f88ff1abdc2fe022115e7bd166f67dd14ab3266e8643"
RECORDS = [
    ("MX", DOMAIN, "MX", "10 mail.r14s.ch."),
    ("Mail address", MX, "A", IP),
    ("Policy address", STS, "A", IP),
    ("SPF", DOMAIN, "TXT", '"v=spf1 mx a:mail.r14s.ch -all"'),
    (
        "DMARC",
        "_dmarc." + DOMAIN,
        "TXT",
        '"v=DMARC1; p=reject; rua=mailto:dmarc@r14s.ch"',
    ),
    (
        "TLS reports",
        "_smtp._tls." + DOMAIN,
        "TXT",
        '"v=TLSRPTv1; rua=mailto:tlsrpt@r14s.ch"',
    ),
    ("MTA-STS", "_mta-sts." + DOMAIN, "TXT", '"v=STSv1; id=2026123101"'),
    ("DKIM", DKIM, "TXT", ""),
]


def command(*args):
    return subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=8,
        text=True,
    ).stdout


def valid(rr, lines):
    label, _, _, expected = rr
    if label == "DKIM":
        return (
            len(lines) == 1
            and hashlib.sha256((lines[0] + "\n").encode()).hexdigest() == KEY_HASH
        )
    if label == "SPF":
        lines = [s for s in lines if s.lower().startswith('"v=spf1')]
    return lines == [expected]


def check_dns(rr):
    label, name, kind, _ = rr
    for ns in ("ns41.infomaniak.com", "ns42.infomaniak.com"):
        answer = command(
            "/usr/bin/dig",
            "-r",
            "+short",
            "+tries=1",
            "+timeout=3",
            "+norecurse",
            "@" + ns,
            name,
            kind,
        )
        if not valid(rr, answer.splitlines()):
            return False
    # Independently validate the resolver's actual data. The delegated DKIM zone is currently unsigned.
    answer = command("/usr/bin/delv", name, kind)
    if "; fully validated" not in answer and not (
        name == DKIM and "; unsigned answer" in answer
    ):
        return False
    records = [
        l.split(None, 4)[4]
        for l in answer.splitlines()
        if not l.startswith(";")
        and len(l.split(None, 4)) == 5
        and l.split(None, 4)[3] == kind
    ]
    return valid(rr, records)


def reverse():
    return (
        command(
            "/usr/bin/dig", "-r", "+timeout=3", "+tries=1", "+short", "-x", IP
        ).strip()
        == MX + "."
    )


def ssh_banner():
    with socket.create_connection(("127.0.0.1", 22), timeout=5) as conn:
        return conn.recv(256).startswith(b"SSH-2.0-")


def leaf(s):
    return hashlib.sha256(s.getpeercert(True)).hexdigest()


def endpoint(port, name=MX):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if port in (25, 465, 587):
        cls = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
        with cls(
            name,
            port,
            timeout=7,
            local_hostname=DOMAIN,
            **({"context": ctx} if port == 465 else {}),
        ) as client:
            if port != 465:
                if client.ehlo()[0] != 250 or client.has_extn("auth"):
                    return None
                client.starttls(context=ctx)
            if client.ehlo()[0] != 250 or client.has_extn("auth") != (port != 25):
                return None
            return leaf(client.sock)
    if port in (143, 993):
        cls = imaplib.IMAP4_SSL if port == 993 else imaplib.IMAP4
        with cls(
            name, port, timeout=7, **({"ssl_context": ctx} if port == 993 else {})
        ) as client:
            if port == 143:
                if "STARTTLS" not in client.capabilities:
                    return None
                client.starttls(ctx)
            if client.capability()[0] != "OK":
                return None
            return leaf(client.sock)
    conn = http.client.HTTPSConnection(name, timeout=7, context=ctx)
    try:
        conn.connect()
        fp = leaf(conn.sock)
        if name == STS:
            conn.request("GET", "/.well-known/mta-sts.txt")
            r = conn.getresponse()
            if (
                r.status != 200
                or r.headers.get_content_type() != "text/plain"
                or r.read(1024).splitlines()
                != [
                    b"version: STSv1",
                    b"mode: testing",
                    b"mx: mail.r14s.ch",
                    b"max_age: 86400",
                ]
            ):
                return None
        return fp
    finally:
        conn.close()


def probe():
    todo = {rr[0]: (lambda rr=rr: check_dns(rr)) for rr in RECORDS}
    todo["Reverse DNS"] = reverse
    todo["SSH"] = ssh_banner
    for name, ports in (
        (MX, (25, 465, 587, 143, 993)),
        (DOMAIN, (443,)),
        (STS, (443,)),
    ):
        for port in ports:
            todo[name + "/" + str(port)] = lambda p=port, n=name: endpoint(p, n)
    ok = {}
    for pause in (0, 5, 20):
        if not todo:
            break
        time.sleep(pause)
        for k, f in list(todo.items()):
            try:
                result = f()
                if result:
                    ok[k] = result
                    del todo[k]
            except Exception:
                pass
    return {"ok": ok, "failed": sorted(todo)}


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit(2)
    print(json.dumps(probe()))
