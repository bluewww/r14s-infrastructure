"""Serve lab DNS records without forwarding queries."""

import base64
import socket
import struct
import subprocess
from pathlib import Path

if socket.gethostname() != "r14s-lab" or Path.cwd() != Path("/run/drill"):
    raise SystemExit("Run inside the offline guest")


def name(s: str) -> bytes:
    return b"".join(bytes([len(w)]) + w.encode() for w in s.split(".")) + b"\0"


def record(t: int, src: str | list[bytes]) -> bytes:
    if t == 16 and isinstance(src, list):
        return b"".join(bytes([len(a)]) + a for a in src)
    if not isinstance(src, str):
        raise ValueError("Unexpected DNS record data")
    if t == 1:
        return socket.inet_aton(src)
    if t == 12:
        return name(src)
    if t == 15:
        return b"\0\x0a" + name(src)
    raise ValueError("Unexpected DNS record type")


key = next(
    line.split()[1].split(":", 2)[2]
    for line in Path("/etc/postfix/dkim/keytable").read_text().splitlines()
    if "r14s.ch:mail:" in line and not line.strip().startswith("#")
)
pub = subprocess.check_output(
    ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"]
)
material = base64.b64encode(pub)
txt = [b"v=DKIM1; k=rsa; p="] + [
    material[i : i + 200] for i in range(0, len(material), 200)
]
rr: dict[str, dict[int, str | list[bytes]]] = {
    "mail.r14s.ch": {1: "192.0.2.1"},
    "r14s.ch": {1: "192.0.2.1", 15: "mail.r14s.ch"},
    "mta-sts.r14s.ch": {1: "192.0.2.1"},
    "1.2.0.192.in-addr.arpa": {12: "mail.r14s.ch"},
    "2.2.0.192.in-addr.arpa": {12: "mx.receiver.test"},
    "receiver.test": {1: "192.0.2.2", 15: "mx.receiver.test"},
    "mx.receiver.test": {1: "192.0.2.2"},
    "mail._domainkey.r14s.ch": {16: txt},
    "localhost": {1: "127.0.0.1"},
}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.1", 53))
while True:
    msg, peer = s.recvfrom(4096)
    try:
        i = 12
        labels = []
        while msg[i]:
            n = msg[i]
            labels.append(msg[i + 1 : i + 1 + n].decode("ascii"))
            i += 1 + n
        q = ".".join(labels).lower()
        kind = struct.unpack("!H", msg[i + 1 : i + 3])[0]
        reply = b""
        if kind in rr.get(q, {}):
            data = record(kind, rr[q][kind])
            reply = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
        head = msg[:2] + struct.pack(
            "!HHHHH", 0x8580 if q in rr else 0x8583, 1, int(bool(reply)), 0, 0
        )
        s.sendto(head + msg[12 : i + 5] + reply, peer)
    except (UnicodeError, IndexError, struct.error):
        pass
