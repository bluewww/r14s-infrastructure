import datetime
import hashlib
import json
import os
import pwd
import re
import socket
import ssl
import stat
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Literal, NotRequired, TypedDict, Unpack
from xml.etree import ElementTree

unavailable: set[str] = set()


def run(tag: str, *args: str) -> str:
    try:
        p = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            check=False,
        )
        if p.returncode == 0:
            return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    unavailable.add(tag)
    return ""


def safe_file(path: Path) -> bool:
    try:
        st = path.lstat()
        return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
    except OSError:
        return False


FirewallValue = int | list[str] | list[int] | dict[str, bool]


def firewall() -> dict[str, dict[str, FirewallValue]]:
    result: dict[str, dict[str, FirewallValue]] = {}
    for permanent in (False, True):
        tag = "permanent" if permanent else "runtime"

        def fw(*flags: str, permanent: bool = permanent, tag: str = tag) -> str:
            return run(
                tag, "firewall-cmd", *(["--permanent"] if permanent else []), *flags
            )

        rules = fw("--zone=public", "--list-all")
        fields = {
            name: v.strip()
            for name, v in re.findall(r"^  ([\w-]+):[ \t]*(.*)$", rules, re.MULTILINE)
        }
        services = set(fields.get("services", "").split())
        known = {
            "dhcpv6-client",
            "http",
            "https",
            "imap",
            "imaps",
            "smtp",
            "smtp-submission",
            "smtps",
            "ssh",
            "cockpit",
            "pcp",
            "pcp-pmcd",
            "pcp-pmproxy",
        }
        info: dict[str, FirewallValue] = {
            "services": sorted(services & known),
            "additional_services": len(services - known),
            "simple_ports": re.findall(
                r"\b\d{1,5}(?:-\d{1,5})?/(?:tcp|udp)\b", fields.get("ports", "")
            ),
            "other_openings": {
                k: bool(fields.get(k))
                for k in ("source-ports", "protocols", "forward-ports", "sources")
            },
            "rich_rule_count": len(
                fw("--zone=public", "--list-rich-rules").splitlines()
            ),
            "direct_rules": len(fw("--direct", "--get-all-rules").splitlines()),
            "policies": len(fw("--get-policies").split()),
            "forwarding": fields.get("forward") == "yes",
            "masquerade": fields.get("masquerade") == "yes",
            "target_default": fields.get("target") == "default",
        }
        if not permanent:
            info["default_public"] = fw("--get-default-zone") == "public"
            info["active_nonpublic"] = sum(
                not line.startswith(" ") and line.strip() != "public"
                for line in fw("--get-active-zones").splitlines()
            )
        result[tag] = info
    raw = run("nftables", "nft", "-n", "list", "ruleset")
    allow = sorted({int(v) for v in re.findall(r"\btcp dport (\d+) accept\b", raw)})
    result["nft"] = {
        "simple_tcp_accepts": allow,
        "nat_rules": len(
            re.findall(r"(?m)^\s*(?:[^\n]+ )?(?:masquerade|dnat to|snat to)\b", raw)
        ),
        "pcp_port_in_accept_rule": any(
            re.search(r"\b4432[123]\b", line) and "accept" in line
            for line in raw.splitlines()
        ),
        "input_hooks": input_hooks(raw),
        "forward_hooks": len(re.findall("hook forward ", raw)),
        "public_input_chain": "filter_IN_public_allow" in raw,
        "fail2ban_ssh": "f2b-sshd" in raw,
    }
    return result


def ssh() -> dict[str, str | int]:
    raw = run("sshd", "/usr/sbin/sshd", "-T")
    wanted = "passwordauthentication kbdinteractiveauthentication pubkeyauthentication permitrootlogin allowagentforwarding allowtcpforwarding allowstreamlocalforwarding disableforwarding x11forwarding gatewayports permittunnel permitopen permitlisten maxauthtries"
    allow = {
        "yes",
        "no",
        "local",
        "remote",
        "any",
        "none",
        "prohibit-password",
        "forced-commands-only",
        "clientspecified",
    }
    result: dict[str, str | int] = {}
    for line in raw.splitlines():
        k, _, v = line.partition(" ")
        if k in wanted.split():
            result[k] = v if v in allow or v.isdecimal() else "restricted-or-other"
    files = [
        Path("/etc/ssh/sshd_config"),
        *Path("/etc/ssh/sshd_config.d").glob("*.conf"),
    ]
    result["match_blocks"] = sum(
        len(
            re.findall(
                r"^\s*Match\s+",
                p.read_text(errors="replace"),
                re.IGNORECASE | re.MULTILINE,
            )
        )
        for p in files
        if safe_file(p)
    )
    return result


def renewal() -> bool:
    from configobj import ConfigObj

    root = Path("/etc/letsencrypt")
    deploy = root / "renewal-hooks/deploy"
    cli = root / "cli.ini"
    if not safe_file(cli) or re.search(
        r"(?mi)^\s*(?:(?:pre|post|renew|deploy)[_-]hook|(?:no[_-])?directory[_-]hooks)\s*(?:=|$)",
        cli.read_text(),
    ):
        return False
    if {p.name for p in deploy.iterdir() if os.access(p, os.X_OK)} != {
        "r14s-mail", "r14s-mta-sts"
    }:
        return False
    for host, auth, hook in (
        ("mail.r14s.ch", "nginx", "r14s-mail"),
        ("r14s.ch", "nginx", None),
        ("mta-sts.r14s.ch", "webroot", "r14s-mta-sts"),
    ):
        conf = root / "renewal" / (host + ".conf")
        if not safe_file(conf) or conf.resolve() != conf:
            return False
        params = ConfigObj(str(conf), interpolation=False, file_error=True)["renewalparams"]
        if not isinstance(params, Mapping):
            return False
        expected = {"renew_hook": str(deploy / hook)} if hook else {}
        hooks = {k: v for k, v in params.items() if k.endswith(("_hook", "-hook"))}
        if params.get("authenticator") != auth or hooks != expected:
            return False
        if hook and not matches(deploy / hook, PINS[str(deploy / hook)]):
            return False
    return True


DOMAIN = "r14s.ch"
MX = "mail.r14s.ch"


def regular(path: Path, owner: int = 0) -> bool:
    try:
        s = path.lstat()
        return stat.S_ISREG(s.st_mode) and s.st_uid == owner and not s.st_mode & 0o022
    except OSError:
        return False


def dkim() -> dict[str, bool]:
    table = Path("/etc/postfix/dkim/keytable")
    if not regular(table):
        raise ValueError
    entries = [
        row.split()[1].split(":", 2)
        for row in table.read_text().splitlines()
        if row.strip() and not row.lstrip().startswith("#")
    ]
    keys = [Path(k[2]) for k in entries if k[:2] == [DOMAIN, "mail"]]
    if len(keys) != 1:
        raise ValueError
    key = keys[0]
    if (
        not key.is_absolute()
        or key.resolve(strict=True) != key
        or not key.is_relative_to(table.parent)
    ):
        raise ValueError
    user = pwd.getpwnam("opendkim")
    if not (regular(key, user.pw_uid) or regular(key)):
        raise ValueError
    # The standard validator runs as the signing account. No key bytes are
    # returned to this script, and all diagnostic text stays on the server.
    proc = subprocess.run(
        [
            "/usr/sbin/opendkim-testkey",
            "-x",
            "/dev/null",
            "-d",
            DOMAIN,
            "-s",
            "mail",
            "-k",
            str(key),
            "-vvv",
        ],
        user=user.pw_uid,
        group=user.pw_gid,
        extra_groups=[],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=25,
        check=False,
    )
    output = (proc.stdout + proc.stderr).lower()
    return {
        "test_success": proc.returncode == 0 and b"key ok" in output,
        "validator_reports_mismatch": b"mismatch" in output
        or b"do not match" in output,
        "validator_reports_unsigned_dns": b"key not secure" in output,
        "validator_access_problem": b"permission denied" in output,
        "key_world_readable": bool(key.stat().st_mode & 4),
        "key_group_readable": bool(key.stat().st_mode & 32),
        "key_owned_by_signer": key.stat().st_uid == user.pw_uid,
    }


ZONE = "/etc/firewalld/zones/public.xml"
WORKER = "/usr/local/lib/r14s-7b.py"
MANIFEST_SHA = "c2f5de104200f40451437e963dbc3beeef38710337c4cb4a110e525b4520af20"
MODES: dict[str, int] = {}


def equivalent_zone(raw: bytes) -> bool:
    try:
        zone = ElementTree.fromstring(raw)
    except (ElementTree.ParseError, ValueError, LookupError):
        return False
    names = []
    if zone.tag != "zone" or zone.attrib or (zone.text or "").strip():
        return False
    for child in zone:
        if len(child) or (child.tail or "").strip():
            return False
        if child.tag in ("short", "description") and not child.attrib:
            continue
        if (child.tag != "service" or set(child.attrib) != {"name"}
                or (child.text or "").strip()):
            return False
        names.append(child.attrib["name"])
    return sorted(names) == PUBLIC_SERVICES


def matches(path: Path, pin: str) -> bool:
    try:
        if path.resolve() != path or not safe_file(path):
            return False
        st = path.stat()
        name = str(path)
        if st.st_size >= 2000000:
            return False
        if name in MODES and (st.st_gid or stat.S_IMODE(st.st_mode) != MODES[name]):
            return False
        raw = path.read_bytes()
        if name == ZONE:
            return equivalent_zone(raw)
        if name == WORKER:
            marker = f'MANIFEST_SHA = "{MANIFEST_SHA}"'.encode()
            if raw.count(marker) != 1:
                return False
            raw = raw.replace(marker, b'MANIFEST_SHA = "' + b"0" * 64 + b'"')
        return hashlib.sha256(raw).hexdigest() == pin
    except (RuntimeError, OSError):
        return False


def load_pins() -> None:
    if not safe_file(MANIFEST) or MANIFEST.resolve() != MANIFEST:
        raise ValueError("Unsafe manifest")
    st = MANIFEST.stat()
    if st.st_size > 262144 or st.st_gid or stat.S_IMODE(st.st_mode) != 0o644:
        raise ValueError("Unexpected manifest permissions or size")
    raw = MANIFEST.read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA:
        raise ValueError("Manifest changed")
    data = json.loads(raw)
    PINS.clear()
    MODES.clear()
    PINS.update(data["maps"])
    for name, entry in data["files"].items():
        PINS[name] = entry["sha256"]
        MODES[name] = int(entry["mode"], 8)
    PINS[str(MANIFEST)] = MANIFEST_SHA
    MODES[str(MANIFEST)] = 0o644


class Timer(TypedDict):
    active: bool
    enabled: bool
    scheduled: bool
    reload_pending: bool
    overrides: int


class Service(TypedDict):
    root: bool
    reload_pending: bool
    unreviewed_overrides: int
    fragment_known: bool


class Baseline(TypedDict):
    matches_source: dict[str, bool]
    host_credential_private: bool
    backup_credential_private: bool
    timers: dict[str, Timer]
    services: dict[str, Service]


def baseline() -> Baseline:
    def private(job: str) -> bool:
        path = Path("/var/lib/r14s-monitor") / (job + ".url")
        return (
            path.resolve() == path
            and safe_file(path)
            and not path.stat().st_mode & 0o077
            and path.stat().st_size > 0
        )

    data: Baseline = {
        "matches_source": {name: matches(Path(name), pin) for name, pin in PINS.items()},
        "host_credential_private": private("host"),
        "backup_credential_private": private("backup"),
        "timers": {},
        "services": {},
    }
    for name in (
        "r14s-monitor-host",
        "r14s-monitor-backup",
        "r14s-mailreports",
        "rsnapshot-daily",
        "rsnapshot-weekly",
        "certbot",
        "etckeeper",
        *("r14s-backup-" + j for j in ("mail", "full", "retention", "check")),
    ):
        unit = name + ".timer"
        row = run(
            unit,
            "systemctl",
            "show",
            unit,
            "-p",
            "ActiveState,UnitFileState,NeedDaemonReload,DropInPaths,NextElapseUSecRealtime",
        )
        props = dict(line.split("=", 1) for line in row.splitlines() if "=" in line)
        data["timers"][name] = {
            "active": props.get("ActiveState") == "active",
            "enabled": props.get("UnitFileState") == "enabled",
            "scheduled": props.get("NextElapseUSecRealtime", "")
            not in ("", "n/a", "infinity"),
            "reload_pending": props.get("NeedDaemonReload") == "yes",
            "overrides": len(props.get("DropInPaths", "").split()),
        }
    for name in (
        "r14s-monitor-host",
        "r14s-monitor-backup",
        "r14s-health",
        "r14s-kernel-check",
        "r14s-mailreports",
        "r14s-mailreports-scan",
        "r14s-backup@mail",
        "r14s-backup@full",
        "r14s-backup@check",
        "r14s-backup@retention",
        "rsnapshot@daily",
        "rsnapshot@weekly",
    ):
        unit = name + ".service"
        row = run(
            unit,
            "systemctl",
            "show",
            unit,
            "-p",
            "User,NeedDaemonReload,DropInPaths,FragmentPath",
        )
        props = dict(line.split("=", 1) for line in row.splitlines() if "=" in line)
        data["services"][name] = {
            "root": props.get("User") in ("", "root"),
            "reload_pending": props.get("NeedDaemonReload") == "yes",
            "unreviewed_overrides": sum(
                f not in PINS for f in props.get("DropInPaths", "").split()
            ),
            "fragment_known": props.get("FragmentPath") in PINS,
        }
    return data


def policies() -> dict[str, str | int | list[int]]:
    out: dict[str, str | int | list[int]] = {}
    for key, allowed in {
        "ssl": ["yes", "required", "no"],
        "disable_plaintext_auth": ["yes", "no"],
        "ssl_min_protocol": ["TLSv1.2", "TLSv1.3"],
        "auth_mechanisms": ["plain", "plain login", "login plain"],
    }.items():
        value = run("dovecot-" + key, "/usr/bin/doveconf", "-h", key)
        out[key] = value if value in allowed else "other-or-unavailable"
    for key in ("passdb", "userdb"):
        text = run("dovecot-" + key, "/usr/bin/doveconf", "-n", key)
        out[key + "_pam"] = bool(re.search(r"(?m)^\s*driver\s*=\s*pam\s*$", text))
        out[key + "_drivers"] = len(re.findall(r"(?m)^\s*driver\s*=", text))
    out["mail_tls_only_auth"] = (
        run("postconf", "/usr/sbin/postconf", "-h", "smtpd_tls_auth_only") == "yes"
    )
    out["postfix_sender_map"] = (
        run("postconf", "/usr/sbin/postconf", "-h", "smtpd_sender_login_maps")
        == "pcre:/etc/postfix/login_maps.pcre"
    )
    out["virtual_db_not_older"] = (
        Path("/etc/postfix/virtual.db").stat().st_mtime_ns
        >= Path("/etc/postfix/virtual").stat().st_mtime_ns
    )
    for proto, flags in (("tcp", "-Hlnt"), ("udp", "-Hlnu")):
        rows = run("sockets", "ss", flags).splitlines()
        out["non_loopback_" + proto] = sorted(
            {
                int(addr[-1])
                for row in rows
                if len(row.split()) >= 5
                and (addr := row.split()[3].rsplit(":", 1))
                and addr[0] != "[::1]"
                and not addr[0].startswith("127.")
                and addr[-1].isdecimal()
            }
        )
    return out


def mail_size() -> dict[str, int]:
    # Drop privileges before traversing the mailbox. du only reads metadata.
    u = pwd.getpwnam("bluew")
    path = Path("/home/bluew/Mail")
    if path.resolve() == path and path.is_dir() and path.stat().st_uid == u.pw_uid:
        proc = subprocess.run(
            ["/usr/bin/ionice", "-c", "3", "/usr/bin/du", "-xsm", "--", str(path)],
            check=False,
            user=u.pw_uid,
            group=u.pw_gid,
            extra_groups=[],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
        if not proc.returncode:
            return {"mail": int(proc.stdout.split()[0])}
    unavailable.add("mail-size")
    return {}


PUBLIC_SERVICES = [
    "dhcpv6-client",
    "http",
    "https",
    "imap",
    "imaps",
    "smtp",
    "smtp-submission",
    "smtps",
    "ssh",
]
PUBLIC_ZONE = {
    "additional_services": 0,
    "direct_rules": 0,
    "forwarding": False,
    "masquerade": False,
    "other_openings": {
        "forward-ports": False,
        "protocols": False,
        "source-ports": False,
        "sources": False,
    },
    "policies": 1,
    "rich_rule_count": 0,
    "simple_ports": [],
    "target_default": True,
    "services": PUBLIC_SERVICES,
}
EXPECTED = {
    "Firewall": {
        "nft": {
            "forward_hooks": 1,
            "input_hooks": 1,
            "nat_rules": 0,
            "pcp_port_in_accept_rule": False,
            "public_input_chain": True,
            "simple_tcp_accepts": [22, 25, 80, 143, 443, 465, 587, 993],
        },
        "permanent": PUBLIC_ZONE,
        "runtime": {**PUBLIC_ZONE, "active_nonpublic": 0, "default_public": True},
    },
    "SSH": {
        "allowagentforwarding": "no",
        "allowstreamlocalforwarding": "local",
        "allowtcpforwarding": "no",
        "disableforwarding": "no",
        "gatewayports": "no",
        "kbdinteractiveauthentication": "no",
        "match_blocks": 0,
        "maxauthtries": "6",
        "passwordauthentication": "no",
        "permitlisten": "any",
        "permitopen": "any",
        "permitrootlogin": "no",
        "permittunnel": "no",
        "pubkeyauthentication": "yes",
        "x11forwarding": "no",
    },
    "Mail and ports": {
        "auth_mechanisms": "plain login",
        "disable_plaintext_auth": "yes",
        "mail_tls_only_auth": True,
        "non_loopback_tcp": [22, 25, 80, 143, 443, 465, 587, 993],
        "non_loopback_udp": [],
        "passdb_drivers": 1,
        "passdb_pam": True,
        "postfix_sender_map": True,
        "ssl": "required",
        "ssl_min_protocol": "TLSv1.2",
        "userdb_drivers": 1,
        "userdb_pam": False,
        "virtual_db_not_older": True,
    },
    "Renewal hooks": True,
}
PINS: dict[str, str] = {}
"""Scheduled review. The launcher adds selected read-only audit functions and expected settings."""

import ipaddress
import math
import runpy
import statistics
import sys
import tempfile
from zoneinfo import ZoneInfo

LIB = Path("/usr/local/lib")
MANIFEST = LIB / "r14s-7b-baseline.json"
HOSTDIR = Path("/var/lib/r14s-review")
REPODIR = Path("/var/lib/r14s-restore-check")
NOW = int(time.time())
DAY = 86400
Z = ZoneInfo("Europe/Zurich")
BOOT = Path("/proc/sys/kernel/random/boot_id")
JAILS = ("sshd", "postfix", "postfix-sasl", "dovecot")


class StorageDay(TypedDict):
    day: int
    free: int
    inodes: int
    snapshots: int
    journal: int
    logs: int
    packages: int
    lists: int
    mail: int
    mail_run: NotRequired[list[int]]
    full_run: NotRequired[list[int]]
    daily_run: NotRequired[list[int]]
    weekly_run: NotRequired[list[int]]
    check_run: NotRequired[list[int]]


class State(TypedDict, total=False):
    stamp: int
    ok: bool
    boot: str
    history: dict[str, int]
    days: list[StorageDay]
    config_at: int
    sample_at: int


class Report(TypedDict):
    stamp: int
    critical: list[list[str]]
    review: list[list[str]]
    storage: NotRequired[dict[str, int]]
    restore: NotRequired[dict[str, int]]
    bans_checked: NotRequired[int]
    boot: NotRequired[str]


def get(path: Path) -> State:
    if not path.exists():
        return {}
    if path.resolve() != path or not safe_file(path) or path.stat().st_size > 262144:
        raise ValueError
    return json.loads(path.read_bytes())


def store(path: Path, data: Mapping[str, object], mode: int = 0o600) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(json.dumps(data, sort_keys=True).encode())
            f.flush()
            if mode == 0o640:
                os.fchown(f.fileno(), 0, pwd.getpwnam("bluew").pw_gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


class Credentials(TypedDict, total=False):
    user: int
    group: int
    extra_groups: list[int]
    env: dict[str, str]


def output(*args: str, timeout: int = 25, **kw: Unpack[Credentials]) -> str:
    return subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
        timeout=timeout,
        **kw,
    ).stdout.strip()


def restricted() -> Credentials:
    u = pwd.getpwnam("nobody")
    return dict(
        user=u.pw_uid,
        group=u.pw_gid,
        extra_groups=[],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/", "LC_ALL": "C"},
    )


def alias_check() -> bool:
    table = Path("/etc/postfix/virtual")
    login = table.with_name("login_maps.pcre")
    if not all(matches(f, PINS[str(f)]) for f in (table, login)):
        return False
    addresses = {
        fields[0]
        for line in table.read_text().splitlines()
        if len(fields := line.partition("#")[0].split()) == 2 and fields[1] == "bluew"
    }

    def query(addr: str, db: str) -> bool:
        p = subprocess.run(
            ["/usr/sbin/postmap", "-q", addr, db],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=5,
            **restricted(),
        )
        if p.returncode not in (0, 1):
            raise ValueError
        return p.stdout.strip() == b"bluew"

    auth = {a for a in addresses if query(a, "pcre:" + str(login))}
    return (
        len(addresses) == 15
        and len(auth) == 4
        and "balasr@r14s.ch" in auth
        and query("bluew@r14s.ch", "pcre:" + str(login))
        and all(query(a, "hash:" + str(table)) for a in addresses)
    )


def input_hooks(raw: str) -> int:
    # An iptables-nft INPUT hook appears after the first real ban. Ignore only
    # filter tables where INPUT contains exclusively Fail2ban jumps.
    count = raw.count("hook input ")
    for table in re.findall(r"(?ms)^table ip6? filter \{(.*?)^\}", raw):
        chain = re.search(r"(?ms)^\s*chain INPUT \{(.*?)^\s*\}", table)
        if not chain:
            continue
        lines = [s.strip() for s in chain[1].splitlines() if s.strip()]
        if (
            len(lines) > 1
            and "hook input " in lines[0]
            and "policy accept" in lines[0]
            and all(re.search(r'\bjump "?f2b-[\w-]+"?$', line) for line in lines[1:])
        ):
            count -= 1
    return count


def ban_rules(
    rules: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, jail: str
) -> bool:
    # Follow an INPUT jump to the ban rule, including the local logging variant.
    jumps = set(re.findall(r"(?m)^-A INPUT .*?-j (f2b-[\w-]+)(?:\s|$)", rules))
    for line in rules.splitlines():
        parts = line.split()
        if not (
            len(parts) > 5
            and parts[0] == "-A"
            and parts[1] in jumps
            and parts[1].lower() == "f2b-" + jail
            and "-s" in parts
            and "-j" in parts
        ):
            continue
        if parts[parts.index("-s") + 1].split("/")[0] != str(ip):
            continue
        target = parts[parts.index("-j") + 1]
        if target in {"DROP", "REJECT"} or (
            target == parts[1] + "-log"
            and re.search(
                r"(?m)^-A " + re.escape(target) + r" .*?-j (?:REJECT|DROP)\b", rules
            )
        ):
            return True
    return False


def jail_status(jail: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    status = output("/usr/bin/fail2ban-client", "status", jail)
    banned = re.search(r"Currently banned:[ \t]*(\d+)", status)
    addresses = re.search(r"Banned IP list:[ \t]*(.*)", status)
    if not banned or not addresses:
        raise ValueError("Incomplete jail status")
    ips = [ipaddress.ip_address(x) for x in addresses[1].split()]
    if int(banned[1]) != len(ips):
        raise ValueError("Inconsistent jail status")
    return ips


def bans() -> tuple[list[str], int]:
    missing = []
    count = 0
    by_version = {}
    for name in JAILS:
        if (
            "iptables"
            not in output("/usr/bin/fail2ban-client", "get", name, "actions").lower()
        ):
            missing.append(name)
            continue
        ips = jail_status(name)
        for ip in ips:
            if ip.version not in by_version:
                cmd = (
                    "/usr/sbin/iptables-save"
                    if ip.version == 4
                    else "/usr/sbin/ip6tables-save"
                )
                by_version[ip.version] = output(cmd, "-t", "filter")
            if not ban_rules(by_version[ip.version], ip, name):
                if ip in jail_status(name):
                    missing.append(name)
                continue
            count += 1
    return sorted(set(missing)), count


def forecast(history: list[StorageDay], key: Literal["free", "inodes"]) -> int | None:
    # Median of slopes spanning at least one week. A one-day spike should not trigger a forecast.
    if len(history) < 14 or history[-1]["day"] - history[0]["day"] < 13:
        return None
    pairs = [
        (a[key] - b[key]) / (b["day"] - a["day"])
        for i, b in enumerate(history)
        for a in history[:i]
        if b["day"] - a["day"] >= 7
    ]
    if not pairs:
        return None
    rate = statistics.median(pairs)
    return math.ceil(history[-1][key] / rate) if rate > 0 else None


def storage(report: Report) -> None:
    def size(path: str) -> int:
        d = Path(path)
        if not d.is_dir() or d.resolve() != d or d.stat().st_uid != 0:
            raise ValueError
        return int(output("/usr/bin/du", "-xsm", "--", path, timeout=90).split()[0])

    fs = os.statvfs("/")
    row: StorageDay = {
        "day": datetime.datetime.fromtimestamp(NOW, Z).date().toordinal(),
        "free": fs.f_bavail * fs.f_frsize // 1048576,
        "inodes": fs.f_favail,
        "snapshots": size("/var/cache/rsnapshot"),
        "journal": size("/var/log/journal"),
        "logs": size("/var/log"),
        "packages": size("/var/cache/apt/archives"),
        "lists": size("/var/lib/apt/lists"),
        "mail": mail_size()["mail"],
    }
    metrics = get(Path("/var/lib/r14s-health/metrics.json"))
    if 0 <= NOW - metrics.get("stamp", 0) <= 30 * 3600:
        for job in ("mail", "full", "daily", "weekly", "check"):
            h = metrics.get("history", {})
            if h.get("last_" + job):
                row[job + "_run"] = [h["last_" + job], h.get("duration_" + job, 0)]
    path = HOSTDIR / "history.json"
    history = [
        r for r in get(path).get("days", []) if 0 < row["day"] - r["day"] < 90
    ] + [row]
    store(path, {"days": history})
    for job in ("mail", "full", "daily", "weekly", "check"):
        samples = {}
        for r in history:
            if job + "_run" in r:
                start, duration = r[job + "_run"]
                samples[start] = duration
        times = [s for s in samples.values() if s > 0]
        if len(times) >= 8 and times[-1] > max(60, 3 * statistics.median(times[:-1])):
            report["review"].append(
                [
                    "Backup time",
                    job.capitalize() + " job took over three times its usual duration.",
                ]
            )
    report["storage"] = {
        "samples": len(history),
        "snapshots": row["snapshots"],
        "mail": row["mail"],
    }
    for key, label in (("free", "Disk space"), ("inodes", "Free inodes")):
        days = forecast(history, key)
        if days is not None and days <= 30:
            report["review"].append(
                [label, f"At the recent rate, about {days} days remain."]
            )
    if len(history) > 1:
        old = history[max(0, len(history) - 8)]
        for key in ("snapshots", "mail", "logs", "packages", "lists"):
            growth = row[key] - old[key]
            if growth >= 256 and growth >= 0.1 * old[key]:
                report["review"].append(
                    [
                        "Storage",
                        f"{key.capitalize()} grew by {growth} MiB in {row['day'] - old['day']} days.",
                    ]
                )


def certificate_checks(report: Report) -> None:
    probe = json.loads(
        output(
            "/usr/bin/python3",
            "-IB",
            str(LIB / "r14s-7b-network.py"),
            timeout=210,
            **restricted(),
        )
    )
    for label in probe["failed"]:
        report["critical"].append(["Network", label + " failed three checks."])
    root = Path("/etc/letsencrypt")
    for name, ports in (
        (MX, (25, 465, 587, 143, 993)),
        (DOMAIN, (443,)),
        ("mta-sts." + DOMAIN, (443,)),
    ):
        folder = root / "live" / name
        cert = (folder / "cert.pem").resolve(strict=True)
        key = (folder / "privkey.pem").resolve(strict=True)
        if not (
            cert.parent == key.parent == root / "archive" / name
            and safe_file(cert)
            and safe_file(key)
            and not key.stat().st_mode & 0o077
        ):
            report["critical"].append(
                ["Certificate", name + " file permissions or path changed."]
            )
            continue
        fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        for port in ports:
            tag = name + "/" + str(port)
            if tag not in probe["failed"] and probe["ok"].get(tag) != fp:
                report["critical"].append(
                    ["Certificate", tag + " is serving a different certificate."]
                )


def drift(report: Report) -> None:
    checked = baseline()
    changed = [path for path, ok in checked["matches_source"].items() if not ok]
    if changed:
        report["review"].append(
            ["Files", "Review changes to " + ", ".join(changed[:10]) + "."]
        )
    for k in ("host", "backup"):
        if not checked[k + "_credential_private"]:
            report["critical"].append(
                ["Monitoring", k.capitalize() + " credential is missing or exposed."]
            )
    for name, unit in checked["timers"].items():
        if (
            not unit["active"]
            or not unit["enabled"]
            or unit["reload_pending"]
            or unit["overrides"] != int(name == "rsnapshot-weekly")
        ):
            report["critical"].append(["Timer", "Check " + name + ".timer."])
    for name, unit in checked["services"].items():
        expected_root = (
            name.startswith(("r14s-backup@", "rsnapshot@")) or name == "r14s-health"
        )
        if (
            unit["root"] != expected_root
            or unit["reload_pending"]
            or unit["unreviewed_overrides"]
            or not unit["fragment_known"]
        ):
            report["critical"].append(
                ["Service", "Check " + name + ".service and its overrides."]
            )
    for f in ("s3.json", "repository-id", "password"):
        path = Path("/var/lib/r14s-backup") / f
        if (
            not safe_file(path)
            or path.stat().st_mode & 0o077
            or not path.stat().st_size
        ):
            report["critical"].append(
                ["Backups", "Repository access files need attention."]
            )
            break
    for unit in (
        "ssh",
        "firewalld",
        "fail2ban",
        "postfix@-",
        "dovecot",
        "opendkim",
        "nginx",
        "spamd",
    ):
        if run("services", "systemctl", "is-active", unit + ".service") != "active":
            report["critical"].append(["Services", unit + " is not running."])
    for label, fn in (
        ("SSH", ssh),
        ("Mail and ports", policies),
        ("Renewal hooks", renewal),
    ):
        if fn() != EXPECTED[label]:
            report["critical"].append(
                [label, "Settings differ from the reviewed configuration."]
            )
    journal = run("journald", "systemd-analyze", "cat-config", "systemd/journald.conf")
    limits = re.findall(r"(?m)^[ \t]*SystemMaxUse[ \t]*=(.*)$", journal)
    if not limits or limits[-1].strip() != "400M":
        report["review"].append(["Journal", "Check the 400 MB journal limit."])
    fw = firewall()
    fw["nft"].pop("fail2ban_ssh", None)
    if (
        fw != EXPECTED["Firewall"]
        or Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "0"
        or Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip() != "0"
    ):
        report["critical"].append(
            ["Firewall", "Review open ports, forwarding and saved rules."]
        )
    if not alias_check():
        report["critical"].append(
            ["Aliases", "Check Postfix delivery and sender maps."]
        )
    apt = output("apt-config", "dump")
    if any(
        key + ' "' + value + '";' not in apt
        for key, value in (
            ("APT::Periodic::Update-Package-Lists", "1"),
            ("APT::Periodic::Unattended-Upgrade", "1"),
            ("Unattended-Upgrade::Automatic-Reboot", "true"),
            ("Unattended-Upgrade::Automatic-Reboot-Time", "21:30"),
        )
    ):
        report["review"].append(["Updates", "Update or reboot settings changed."])
    if Path("/vmlinuz").resolve().name != "vmlinuz-" + os.uname().release:
        report["review"].append(
            [
                "Kernel",
                "Running kernel differs from the default boot image. Check for a pending reboot.",
            ]
        )
    key = dkim()
    if (
        not key["test_success"]
        or key["validator_reports_mismatch"]
        or key["key_world_readable"]
        or key["key_owned_by_signer"]
    ):
        report["critical"].append(
            ["DKIM", "Check the signing key, access rights and DNS."]
        )


CHECK_ERRORS = (
    OSError,
    subprocess.SubprocessError,
    ImportError,
    SyntaxError,
    ValueError,
    LookupError,
    TypeError,
    AttributeError,
    OverflowError,
    RuntimeError,
)


def review(report: Report) -> None:
    for label, fn in (
        ("Configuration", drift),
        ("Storage", storage),
        ("DNS and TLS", certificate_checks),
    ):
        try:
            fn(report)
        except CHECK_ERRORS as exc:
            print("Incomplete", label, type(exc).__name__, flush=True)
            report["critical"].append([label, "Check did not complete."])
    for attempt in range(2):
        try:
            missing, count = bans()
            if not missing:
                report["bans_checked"] = count
                break
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            missing = ["jail status"]
        if attempt == 0:
            time.sleep(3)
        else:
            report["critical"].append(
                [
                    "Fail2ban",
                    "Check " + ", ".join(missing) + " and the matching firewall rules.",
                ]
            )
    if unavailable:
        report["critical"].append(
            ["Checks", "Could not verify " + ", ".join(sorted(unavailable)) + "."]
        )
    report["boot"] = BOOT.read_text().strip()


def recovery(report: Report) -> Literal[False] | None:
    previous = get(REPODIR / "last.json")
    verify = runpy.run_path(str(LIB / "r14s-7b-repository.py"))
    try:
        result = verify["verify"](previous, NOW)
    except verify["Failure"] as exc:
        report["critical"].append(["Recovery", str(exc)])
        return
    except BlockingIOError:
        # Do not turn lock contention into a successful check.
        print("Backup job busy. Keeping the last verification time.", flush=True)
        return False
    store(REPODIR / "last.json", result)
    report["restore"] = result


def due(kind: str, previous: State, now: int) -> bool:
    # The hourly timer also retries failures. Healthy reviews run once daily or on boot.
    if not previous.get("ok") or previous["stamp"] > now:
        return True
    if kind == "daily":
        if previous.get("boot") != BOOT.read_text().strip():
            return True
        local = datetime.datetime.fromtimestamp(now, Z)
        target = local.replace(hour=6, minute=50, second=0, microsecond=0)
        if target > local:
            target -= datetime.timedelta(days=1)
        return previous["stamp"] < target.timestamp()
    # Check after each hourly backup's 30-minute grace period.
    target = ((now - 45 * 60) // 3600) * 3600 + 45 * 60
    return previous["stamp"] < target or previous["stamp"] <= Path(__file__).stat().st_mtime


def main(kind: str) -> None:
    if (
        os.geteuid() != 0
        or socket.gethostname() != "trashbox"
        or kind not in ("daily", "repo")
    ):
        raise SystemExit(2)
    folder = HOSTDIR if kind == "daily" else REPODIR
    if (
        folder.resolve() != folder
        or folder.stat().st_uid != 0
        or folder.stat().st_mode & 0o022
    ):
        raise SystemExit(2)
    os.umask(0o077)
    if not due(kind, get(folder / "status.json"), NOW):
        return
    report: Report = {"stamp": NOW, "critical": [], "review": []}
    try:
        load_pins()
        if kind == "daily":
            review(report)
        elif recovery(report) is False:
            return
    except CHECK_ERRORS as exc:
        print("Incomplete", kind, type(exc).__name__, flush=True)
        report["critical"].append(
            ["Checks", "Could not finish the " + kind + " check."]
        )
    health = {"stamp": NOW, "ok": not report["critical"]}
    if kind == "daily":
        health["boot"] = report.get("boot", "")
    store(folder / "report.json", report, 0o640)
    store(folder / "status.json", health, 0o644)
    print(
        "Verification",
        kind,
        "problems",
        len(report["critical"]),
        "review",
        len(report["review"]),
        flush=True,
    )


if __name__ == "__main__":
    main(sys.argv[1])
