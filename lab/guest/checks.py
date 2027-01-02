import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

if socket.gethostname() != "r14s-lab" or Path.cwd() != Path("/run/drill"):
    raise SystemExit("Run inside the offline guest")


def say(s: str) -> None:
    print("RESULT " + s, flush=True)


def get(*args: str) -> str:
    return subprocess.check_output(args, timeout=15, text=True).strip()


def need(ok: bool, why: str) -> None:
    if not ok:
        say("Check failed " + why)
        sys.exit(1)


addresses = sorted(
    {
        p[0]
        for row in Path("/etc/postfix/virtual").read_text().splitlines()
        if len(p := row.partition("#")[0].split()) == 2 and p[1] == "bluew"
    }
)
need(
    all(
        get("postmap", "-q", a, "hash:/etc/postfix/virtual") == "bluew"
        for a in addresses
    ),
    "recipient lookup",
)
need(Path("/var/spool/postfix/private/auth").is_socket(), "authentication socket")
aliases = [
    a
    for a in addresses
    if subprocess.run(
        ["postmap", "-q", a, "pcre:/etc/postfix/login_maps.pcre"],
        check=False,
        capture_output=True,
    ).stdout.strip()
    == b"bluew"
]
need(
    len(addresses) == 15 and len(aliases) == 4 and "balasr@r14s.ch" in aliases,
    "aliases",
)
senders = list(dict.fromkeys(["bluew@r14s.ch"] + aliases))
need(len(senders) == 5, "sender count")
Path("senders").write_text(json.dumps(senders))
Path("recipients").write_text(json.dumps(addresses))
say("Verified 15 delivery aliases and 4 sender aliases including balasr.")
ports = {
    int(line.split()[3].rsplit(":", 1)[-1])
    for line in get("ss", "-H", "-ltn").splitlines()
}
need(ports == {22, 25, 80, 143, 443, 465, 587, 993, 783, 12301}, "listening ports")
need(get("firewall-cmd", "--get-zone-of-interface=lab0") == "public", "firewall")
expected_jails = {"sshd", "postfix", "postfix-sasl", "dovecot", "sieve"}
for _ in range(40):
    status = subprocess.run(
        ["fail2ban-client", "status"],
        capture_output=True,
        timeout=10,
        text=True,
        check=False,
    )
    jails = set(re.split(r",\s*", status.stdout.partition("Jail list:")[2].strip()))
    if status.returncode == 0 and expected_jails <= jails:
        break
    time.sleep(0.25)
else:
    need(False, "Fail2ban jails missing")
for jail in sorted(jails):
    get("fail2ban-client", "status", jail)
say(
    f"All expected ports are listening. Firewall zone public. {len(jails)} Fail2ban jails active."
)
key = next(
    line.split()[1].split(":", 2)[2]
    for line in Path("/etc/postfix/dkim/keytable").read_text().splitlines()
    if "r14s.ch:mail:" in line and not line.strip().startswith("#")
)
need(
    "v=DKIM1" in get("dig", "+short", "@192.0.2.1", "TXT", "mail._domainkey.r14s.ch"),
    "private TXT",
)

Path("/run/lab-unbound.conf").write_text(
    'server:\n  do-not-query-localhost: no\nforward-zone:\n  name: "."\n  forward-addr: 192.0.2.1\n'
)
Path("/run/lab-unbound.conf").chmod(0o644)
Path("/run/lab-test.conf").write_text("ResolverConfiguration /run/lab-unbound.conf\n")
Path("/run/lab-test.conf").chmod(0o644)
r = subprocess.run(
    [
        "runuser",
        "-u",
        "opendkim",
        "--",
        "opendkim-testkey",
        "-x",
        "/run/lab-test.conf",
        "-d",
        "r14s.ch",
        "-s",
        "mail",
        "-k",
        key,
        "-vvv",
    ],
    cwd="/",
    check=False,
    capture_output=True,
    timeout=20,
)
need(
    r.returncode == 0
    and b"mismatch" not in r.stderr.lower()
    and b"do not match" not in r.stderr.lower(),
    "lab key lookup",
)
say(
    "OpenDKIM matched the lab DNS record derived from the restored key. Public DNS was not tested."
)
need(not get("postqueue", "-j"), "initial queue")
ret = subprocess.run(
    ["ip", "netns", "exec", "peer", "python3", "-IB", "/run/drill/client.py"],
    check=False,
    timeout=240,
)
deadline = time.monotonic() + 10
while (queue := get("postqueue", "-j")) and time.monotonic() < deadline:
    time.sleep(1)
for issue in [
    "name service",
    "mail transport",
    "connect to",
    "host or domain",
    "timed out",
    "dns",
    "temporary",
    "permission denied",
    "unavailable",
    "certificate",
    "tls",
    "refused",
]:
    if issue in queue.lower():
        say("Queue category " + issue)
say(f"Messages left in queue {len(queue.splitlines())}.")
logs = get("journalctl", "-b", "--no-pager", "-o", "cat").lower()
access = [m for m in logs.splitlines() if "permission denied" in m]
sieve = sum("default.svbin" in m for m in access)
say(
    f"Compiled Sieve permission warnings {sieve}. Other permission errors {len(access) - sieve}."
)
need(not access, "permission errors")
need(
    any("reject_warning" in line and "not owned" in line for line in logs.splitlines()),
    "missing sender warning on port 465",
)
need(
    not any(
        x in logs
        for x in (
            "status=deferred",
            "status=bounced",
            "fatal:",
            "sasl authentication failed",
        )
    ),
    "delivery or authentication error",
)
need(
    logs.count("identified spam") == 1
    and logs.count("clean message") == len(set(addresses + ["bluew@r14s.ch"])),
    "SpamAssassin totals",
)
need(logs.count("dkim-signature field added") == 2 * len(senders), "signing count")
raw = sorted(Path(".").glob("*-out-*.eml"))


def verify(data: bytes) -> bytes:
    p = subprocess.run(
        [
            "perl",
            "-MMail::DKIM::Verifier",
            "-e",
            (
                "my $d = Mail::DKIM::Verifier->new(); "
                "while (<STDIN>) { $d->PRINT($_); } $d->CLOSE; print $d->result;"
            ),
        ],
        input=data,
        check=False,
        capture_output=True,
        timeout=15,
    )
    need(p.returncode == 0, "signature verifier")
    return p.stdout


ok = sum(verify(f.read_bytes()) == b"pass" for f in raw)
if raw:
    need(
        verify(raw[0].read_bytes() + b"changed body\r\n") == b"fail", "altered message"
    )
    say("Independent verifier rejected a modified body.")
say(f"Verified delivered DKIM signatures {ok} of {len(raw)} via Mail DKIM.")
need(ret.returncode == 0, "client")
need(not queue, "mail still queued")
need(ok == len(raw) == 2 * len(senders), "DKIM signatures")
