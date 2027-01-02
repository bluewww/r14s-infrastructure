"""Read-only checks. Share counts and validated package and unit names."""

import collections
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import TypeGuard, TypedDict, Unpack
from zoneinfo import ZoneInfo

STATE = Path("/var/lib/r14s-health")
KERNEL_STATE = Path("/var/lib/r14s-kernel-check")
ROOT_VIEW = Path("/var/lib/private/r14s-kernel-check")
FORMAT = "split-v1"
PROGRAM = "/usr/local/lib/r14s-health.py"
DAY = 86400
NOW = int(time.time())
ZURICH = ZoneInfo("Europe/Zurich")

Metrics = dict[str, int | list[str]]


def monday(now: int) -> int:
    local = dt.datetime.fromtimestamp(now, ZURICH)
    start = (local - dt.timedelta(days=local.weekday())).replace(
        hour=8, minute=0, second=0, microsecond=0
    )
    if start > local:
        start -= dt.timedelta(days=7)
    return int(start.timestamp())


def events(text: str) -> Iterator[str]:
    # Return fixed categories only. No IPs, user names, queue IDs or recipient information.
    m = re.search(
        r"\s(postfix/(?:submission/smtpd|smtps/smtpd|smtpd|local|smtp|pipe|bounce|master|qmgr|cleanup|lmtp)|opendkim|dovecot|spamd|sshd)(?:\[\d+\])?: (.*)",
        text,
    )
    if not m:
        return
    service, line = m.groups()
    low = line.lower()
    if service.startswith("postfix/"):
        if re.search(r"(?:^|: )(?:fatal|panic):", low):
            yield "postfix_fatal"
        if service.endswith("/smtpd"):
            if "sasl_username=" in low and ": client=" in low:
                yield "authenticated_submissions"
            if "authentication failed:" in low and "sasl " in low:
                yield "smtp_auth_failure_lines"
            if "noqueue: reject:" in low:
                status = re.search(r"noqueue: reject: .*?: ([45])\d\d\b", low)
                if status:
                    yield "reply_" + status[1] + "xx"
                if "helo command rejected" in low or "helo hostname" in low:
                    if "fully-qualified" in low or "fully qualified" in low:
                        yield "helo_malformed"
                    elif (
                        "host not found" in low
                        or "domain not found" in low
                        or "dns" in low
                    ):
                        yield "helo_dns"
                    if status:
                        yield "helo_" + status[1] + "xx"
                yield "smtp_rejected_commands"
                for reason, expr in (
                    (
                        "recipient",
                        "unknown in local recipient|user unknown|recipient address rejected",
                    ),
                    ("sender", "sender address rejected|sender login"),
                    ("relay", "relay access denied"),
                    ("helo", "helo command rejected|helo hostname"),
                    (
                        "dns",
                        "reverse client|cannot find your hostname|cannot find your reverse hostname",
                    ),
                    ("blocklist", "blocked using|blocklist|blacklist"),
                ):
                    if re.search(expr, low):
                        yield "reject_" + reason
                        break
                else:
                    yield "reject_other"
        elif service in (
            "postfix/smtp",
            "postfix/pipe",
            "postfix/lmtp",
            "postfix/local",
        ):
            target = {
                "postfix/smtp": "remote_recipient",
                "postfix/pipe": "pipe_handoff",
                "postfix/local": "local_recipient",
                "postfix/lmtp": "lmtp_recipient",
            }[service]
            match = re.search(r"\bstatus=(sent|bounced|deferred|expired)\b", low)
            if match:
                yield target + "_" + match[1]
                if (
                    target == "remote_recipient"
                    and match[1] != "sent"
                    and re.search(r"tls|starttls|certificate|ssl", low)
                ):
                    yield "remote_tls_errors"
                if target == "local_recipient" and match[1] == "sent":
                    for role in ("dmarc", "tlsrpt"):
                        if re.search(r"\b(?:orig_to|to)=<" + role + r"@r14s\.ch>", low):
                            yield role + "_local_deliveries"
    elif service == "opendkim":
        if "dkim-signature field added" in low:
            yield "dkim_sign_events"
        if re.search(
            r"cannot load key|can't load key|can't read key|error loading key", low
        ):
            yield "dkim_key_errors"
    elif service == "dovecot":
        if "imap-login: login:" in low:
            port = re.search(r"\blport=(143|993)\b", line)
            yield "imap_" + (port[1] if port else "port_unlogged")
        elif "imap-login:" in low and "auth failed" in low:
            yield "imap_auth_failure_lines"
    elif service == "spamd":
        if "identified spam" in low:
            yield "spam_classifications"
        elif "clean message" in low:
            yield "clean_classifications"
    elif service == "sshd":
        if re.match(r"failed (?:password|publickey|keyboard-interactive)", low):
            yield "ssh_auth_failure_lines"
        if low.startswith("invalid user "):
            yield "ssh_invalid_user_lines"
        if low.startswith("accepted publickey"):
            yield "ssh_key_logins"


def logs() -> dict[str, int]:
    # Runs without root, with the log-reader group only. Correlation stays in memory.
    if os.geteuid() == 0:
        raise PermissionError
    count = collections.Counter()
    rejected = set()
    returned = set()
    for name in ("mail.log", "auth.log", "fail2ban.log", "dpkg.log"):
        first = NOW
        for i in (2, 1, 0):
            f = Path("/var/log") / (
                name + ("" if not i else ".1" if i == 1 else ".2.gz")
            )
            try:
                if f.is_symlink() or not stat.S_ISREG(f.stat().st_mode):
                    raise ValueError
                with (gzip.open if i == 2 else open)(f, "rb") as stream:
                    total = 0
                    while raw := stream.readline(16384):
                        total += len(raw)
                        if total > 64 * 1024**2:
                            count["partial_logs"] += 1
                            break
                        line = raw.decode(errors="replace")
                        date = re.match(
                            r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:\d\d|Z)?)",
                            line,
                        )
                        if not date:
                            continue
                        stamp = dt.datetime.fromisoformat(date[1]).timestamp()
                        first = min(first, stamp)
                        if not 0 <= NOW - stamp <= 7 * DAY:
                            continue
                        if name == "fail2ban.log":
                            match = re.search(r"\[([^]]+)\]\s+Ban ", line)
                            if match:
                                count[
                                    "bans_"
                                    + (
                                        match[1]
                                        if match[1]
                                        in (
                                            "sshd",
                                            "postfix-sasl",
                                            "postfix",
                                            "dovecot",
                                        )
                                        else "other"
                                    )
                                ] += 1
                        elif name == "dpkg.log":
                            match = re.match(
                                r"^\S+ \S+ (install|upgrade|remove|purge) ", line
                            )
                            if match:
                                count["pkg_" + match[1]] += 1
                        else:
                            count.update(events(line))
                            if name == "mail.log" and " postfix/smtpd[" in line:
                                peer = re.search(
                                    r"(?:from |client=)[^\s\[]*\[([0-9a-fA-F.:]{3,45})\]",
                                    line,
                                )
                                if (
                                    peer
                                    and "NOQUEUE: reject:" in line
                                    and "helo" in line.lower()
                                    and "helo command rejected" in line.lower()
                                    and len(rejected) < 50000
                                ):
                                    rejected.add(peer[1])
                                elif (
                                    peer and ": client=" in line and peer[1] in rejected
                                ):
                                    returned.add(peer[1])
            except (OSError, EOFError, ValueError):
                if not i or f.exists():
                    count["partial_logs"] += 1
        if first > NOW - 7 * DAY:
            count["short_logs"] += 1
    count["helo_later_queued_peers"] = len(returned)
    return dict(count)


class Credentials(TypedDict, total=False):
    user: str
    group: str
    extra_groups: list[str]


class RunOptions(Credentials, total=False):
    timeout: int


def command(
    *args: str,
    timeout: int = 30,
    codes: tuple[int, ...] = (0,),
    diagnostics: bool = False,
    **kw: Unpack[Credentials],
) -> tuple[str, int]:
    p = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        **kw,
    )
    if p.returncode not in codes:
        raise RuntimeError
    return (p.stderr if diagnostics else p.stdout).strip(), p.returncode


def run(*args: str, **kw: Unpack[RunOptions]) -> str:
    return command(*args, **kw)[0]


def mail_logs() -> Metrics:
    raw = run(
        "/usr/bin/python3",
        "-IB",
        PROGRAM,
        "logs",
        user="r14s-mon-backup",
        group="adm",
        extra_groups=[],
        timeout=65,
    )
    result = json.loads(raw)
    if (
        not isinstance(result, dict)
        or len(result) > 150
        or not all(
            re.fullmatch("[a-z0-9_-]{1,55}", k) and type(v) is int and 0 <= v < 10**9
            for k, v in result.items()
        )
    ):
        raise ValueError
    return result


def names(entries: Iterable[str], *, units: bool = False) -> list[str]:
    # Never include paths, unit instance identifiers, or arbitrary diagnostic text.
    result = set()
    for entry in entries:
        if units:
            entry = re.sub(
                r"@[^@]*\.(service|timer|socket|mount|target|path|scope)$",
                r"@.\1",
                entry,
            )
            pattern = r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*(?:@\.[a-z]+)?"
        else:
            pattern = r"[a-z0-9][a-z0-9.+-]+(?::[a-z0-9-]+)?"
        if (
            len(entry) <= 96
            and not re.fullmatch(r"(?:[0-9]+\.){3}[0-9]+", entry)
            and re.fullmatch(pattern, entry)
        ):
            result.add(entry)
    return sorted(result)[:24]


def packages() -> Metrics:
    out = {}
    text = run("/usr/sbin/needrestart", "-b", "-r", "l", "-k", "-l", timeout=90)
    if "NEEDRESTART-VER:" not in text:
        raise ValueError
    services = set(re.findall(r"(?m)^NEEDRESTART-SVC: (.+)", text))
    out["restart_services"] = len(services)
    out["service_names"] = names(services, units=True)
    out["restart_sessions"] = text.count("NEEDRESTART-SESS:")
    current = re.search(r"(?m)^NEEDRESTART-KCUR: (\S+)", text)
    expected = re.search(r"(?m)^NEEDRESTART-KEXP: (\S+)", text)
    if current and expected:
        out["kernel_mismatch"] = int(current[1] != expected[1])
    return out


def support() -> Metrics:
    values = {}
    for name in ("ended", "limited", "earlyend"):
        raw = run("/usr/bin/check-support-status", "--no-heading", "--type", name)
        values["support_" + name] = int(bool(raw))
        packages = set(
            re.findall(r"(?m)^\s*- (\S+) \(installed version: [^)]+\)$", raw)
        )
        values[name + "_names"] = names(packages)
        values[name + "_count"] = len(packages)
    return values


def inventory() -> tuple[dict[str, str], dict[str, str]]:
    # Use the same binary package names and states as Debian 12's debsums.
    rows = run(
        "/usr/bin/dpkg-query",
        "-W",
        "-f=" + r"${db:Status-Status}\t${binary:Package}\t${Version}\n",
    )
    kernels = {}
    others = {}
    for line in rows.splitlines():
        status, package, version = line.split("\t")
        if status not in ("installed", "half-configured") or not version:
            continue
        if not re.fullmatch(
            r"[a-z0-9][a-z0-9.+-]+(?::[a-z0-9-]+)?", package
        ) or package.endswith(".deb"):
            raise ValueError("Unexpected package name")
        group = (
            kernels
            if re.fullmatch(r"linux-image-[0-9][a-z0-9.+-]*(?::[a-z0-9-]+)?", package)
            else others
        )
        group[package] = version
    if not kernels or not others:
        raise ValueError("Missing package inventory")
    return kernels, others


def fingerprint(packages: dict[str, str], kernel: bool) -> str:
    h = hashlib.sha256(json.dumps(packages, sort_keys=True).encode())
    if kernel:
        for package in sorted(packages):
            manifest = Path("/var/lib/dpkg/info") / (package + ".md5sums")
            content = manifest.read_bytes()
            if b"lib/modules/" not in content or b"boot/vmlinuz-" not in content:
                raise ValueError("Unexpected kernel manifest")
            h.update(content)
    return h.hexdigest()


class PackageScan(TypedDict):
    code: int
    changed: list[str]
    checked: int


def scan_packages(packages: dict[str, str]) -> PackageScan:
    if not packages:
        raise ValueError("Empty package group")
    stderr, code = command(
        "/usr/bin/debsums",
        "-s",
        *sorted(packages),
        timeout=240,
        codes=(0, 1, 2, 3),
        diagnostics=True,
    )
    changed = set()
    other = False
    for line in stderr.splitlines():
        match = re.fullmatch(
            r"debsums: (?:changed|missing) file .+ \(from (\S+) package\)", line
        )
        if match and match[1] in packages:
            changed.add(match[1])
        elif line.strip():
            other = True
    # Permission errors also set bit 2 in debsums. Never label those as a mismatch.
    incomplete = bool(code & 1 or other or (code & 2 and not changed))
    return {
        "code": 2 * bool(changed) + int(incomplete),
        "changed": sorted(changed),
        "checked": NOW,
    }


def valid(result: object, packages: dict[str, str]) -> TypeGuard[PackageScan]:
    if not isinstance(result, dict):
        return False
    code, changed, checked = (result.get(k) for k in ("code", "changed", "checked"))
    return (
        type(code) is int
        and code in (0, 1, 2, 3)
        and isinstance(changed, list)
        and all(isinstance(k, str) and k in packages for k in changed)
        and changed == sorted(set(changed))
        and bool(changed) == bool(code & 2)
        and type(checked) is int
        and monday(NOW) <= checked <= NOW
    )


def read_result(folder: Path) -> object:
    # Only read a bounded regular file. The dedicated user cannot supply a path.
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(
            "result.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory
        )
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_size > 16384
                or st.st_mode & 0o077
            ):
                raise ValueError("Invalid result file")
            return json.loads(f.read(16385))
    finally:
        os.close(directory)


def kernel_job() -> None:
    # This process has a temporary UID, a read-only system and no capabilities.
    status = Path("/proc/self/status").read_text()
    if (
        os.geteuid() == 0
        or not re.search(r"(?m)^CapBnd:\s+0+$", status)
        or not re.search(r"(?m)^NoNewPrivs:\s+1$", status)
        or not re.search(r"(?m)^Seccomp:\s+2$", status)
        or not os.statvfs("/usr/lib/modules").f_flag & os.ST_RDONLY
    ):
        raise PermissionError("Unsafe kernel checker environment")
    os.environ.clear()
    os.environ.update(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME="/nonexistent"
    )
    kernels, _ = inventory()
    stamp = fingerprint(kernels, True)
    try:
        old = read_result(KERNEL_STATE.resolve(strict=True))
    except (ValueError, OSError):
        old = {}
    if (
        isinstance(old, dict)
        and old.get("inventory") == stamp
        and valid(old, kernels)
        and not old["code"] & 1
    ):
        result = old
    else:
        result = scan_packages(kernels)
    if fingerprint(inventory()[0], True) != stamp:
        raise RuntimeError("Kernel packages changed during check")
    result = dict(
        result,
        inventory=stamp,
        reported=NOW,
        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        monotonic=time.monotonic_ns() // 1000,
    )
    with tempfile.NamedTemporaryFile(dir=KERNEL_STATE, delete=False) as f:
        try:
            f.write(json.dumps(result).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, KERNEL_STATE / "result.json")
        finally:
            Path(f.name).unlink(missing_ok=True)


def completed(result: Mapping[str, object]) -> bool:
    props = dict(
        row.split("=", 1)
        for row in run(
            "systemctl",
            "show",
            "r14s-kernel-check.service",
            "-p",
            "Result,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic",
        ).splitlines()
    )
    return (
        props.get("Result") == "success"
        and props.get("ExecMainStatus") == "0"
        and type(stamp := result.get("monotonic")) is int
        and 0
        < int(props.get("ExecMainStartTimestampMonotonic", 0))
        <= stamp
        <= int(props.get("ExecMainExitTimestampMonotonic", 0))
    )


def integrity() -> Metrics:
    kernels, others = inventory()
    stamp = fingerprint(others, False)
    cache = STATE / "package.json"
    old = json.loads(cache.read_bytes()) if cache.exists() else {}
    base = old.get("base")
    if (
        old.get("format") != FORMAT
        or old.get("inventory") != stamp
        or not valid(base, others)
        or base["code"] & 1
    ):
        base = scan_packages(others)
    raw = run("/usr/bin/debsums", "-l", timeout=90)
    try:
        result = read_result(ROOT_VIEW)
        if (
            not valid(result, kernels)
            or result.get("inventory") != fingerprint(kernels, True)
            or result.get("boot")
            != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or type(reported := result.get("reported")) is not int
            or not 0 <= NOW - reported < 600
            or not completed(result)
        ):
            raise ValueError("No current kernel check")
    except (ValueError, OSError, TypeError, RuntimeError, subprocess.SubprocessError):
        result = PackageScan(code=1, changed=[], checked=0)
    if inventory() != (kernels, others):
        raise RuntimeError("Package list changed during check")
    changed = set(base["changed"] + result["changed"])
    combined = dict(
        integrity_at=base["checked"],
        integrity_code=base["code"] | result["code"],
        no_checksums=len(raw.splitlines()),
        changed_count=len(changed),
        changed_names=names(changed),
        kernel_at=result["checked"],
        kernel_code=result["code"],
        kernel_count=len(kernels),
        other_count=len(others),
    )
    write_json(cache, dict(combined, format=FORMAT, inventory=stamp, base=base), 0o600)
    return combined


def apt() -> Metrics:
    info = {"reboot": int(Path("/run/reboot-required").exists())}
    for label, filename in (
        ("apt_lists", "update-stamp"),
        ("apt_done", "unattended-upgrades-stamp"),
    ):
        info[label] = int((Path("/var/lib/apt/periodic") / filename).stat().st_mtime)
    path = Path("/var/log/unattended-upgrades/unattended-upgrades.log")
    for suffix in ("", ".1", ".2.gz"):
        f = Path(str(path) + suffix)
        if not f.is_file() or f.is_symlink():
            continue
        with (gzip.open if suffix.endswith("gz") else open)(
            f, "rt", errors="replace"
        ) as src:
            lines = src.read(4 * 1024 * 1024)
        if "Starting unattended upgrades script" in lines:
            info["upgrade_errors"] = lines.rsplit(
                "Starting unattended upgrades script", 1
            )[-1].count(" ERROR ")
            break
    text = run(
        "/usr/bin/apt",
        "-o",
        "Dir::Cache::pkgcache=",
        "-o",
        "Dir::Cache::srcpkgcache=",
        "list",
        "--upgradable",
        timeout=50,
    )
    upgrades = [x for x in text.splitlines() if re.match(r"^[\w.+-]+/", x)]
    info["upgrades"] = len(upgrades)
    info["upgrade_names"] = names(x.split("/", 1)[0] for x in upgrades)
    info["kernel_pending"] = int(any(x.startswith("linux-image-") for x in upgrades))
    return info


def host() -> Metrics:
    fs = os.statvfs("/")
    used = fs.f_blocks - fs.f_bfree
    failed = run(
        "systemctl", "--failed", "--no-legend", "--plain", "--no-pager"
    ).splitlines()
    data = {
        "free_mib": fs.f_bavail * fs.f_frsize // 1048576,
        "disk_percent": 100 * used // (used + fs.f_bavail),
        "inode_percent": 100 * (fs.f_files - fs.f_favail) // fs.f_files if fs.f_files else 0,
        "failed_units": len(failed),
        "failed_names": names(
            (line.split()[0] for line in failed if line.strip()), units=True
        ),
    }
    mem = Path("/proc/meminfo").read_text()
    for name in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
        match = re.search(r"(?m)^" + name + r":\s*(\d+)", mem)
        if not match:
            raise ValueError("Missing memory counter")
        data[name] = int(match[1]) // 1024
    for tag, domain in (
        ("web", "r14s.ch"),
        ("mail", "mail.r14s.ch"),
        ("sts", "mta-sts.r14s.ch"),
    ):
        raw = run(
            "/usr/bin/openssl",
            "x509",
            "-noout",
            "-enddate",
            "-in",
            "/etc/letsencrypt/live/" + domain + "/fullchain.pem",
        )
        expiry = dt.datetime.strptime(
            raw.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=dt.UTC)
        data["days_" + tag] = int((expiry.timestamp() - NOW) // DAY)
    return data


def history() -> Metrics:
    data = {}
    for name in ("initial", "mail", "full", "retention", "check", "daily", "weekly"):
        local = name in ("daily", "weekly")
        unit = ("rsnapshot" if local else "r14s-backup") + "@" + name + ".service"
        lines = run(
            "journalctl",
            "--quiet",
            "--system",
            "--no-pager",
            "-u",
            unit,
            "-n",
            "350",
            "-o",
            "json",
            "--output-fields=UNIT,_SYSTEMD_UNIT,MESSAGE_ID,MESSAGE,__REALTIME_TIMESTAMP",
        )
        start = 0
        for line in lines.splitlines():
            e = json.loads(line)
            stamp = int(e["__REALTIME_TIMESTAMP"]) / 1e6
            if (
                e.get("UNIT") == unit
                and e.get("MESSAGE_ID") == "7d4958e842da4a758f6c1cdc7b36dcc5"
            ):
                start = stamp
            if (
                local
                and e.get("UNIT") == unit
                and e.get("MESSAGE_ID") == "39f53479d3a045ac8e11786248231fbf"
            ) or (
                not local
                and e.get("_SYSTEMD_UNIT") == unit
                and e.get("MESSAGE") == "r14s " + name + " successful"
            ):
                data["last_" + name] = int(stamp)
                if start:
                    data["duration_" + name] = max(0, round(stamp - start))
                start = 0
    return data


def write_json(path: Path, data: object, mode: int) -> None:
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as f:
        try:
            f.write(json.dumps(data, sort_keys=True).encode())
            f.flush()
            if mode == 0o640:
                import grp

                os.fchown(f.fileno(), 0, grp.getgrnam("bluew").gr_gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def collect() -> None:
    if os.geteuid() != 0:
        raise PermissionError
    os.environ.clear()
    os.environ.update(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin",
        LC_ALL="C",
        HOME="/nonexistent",
        DEBIAN_FRONTEND="noninteractive",
        NEEDRESTART_MODE="l",
    )
    result: dict[str, Metrics] = {}
    errors = []
    for group in (mail_logs, host, history, apt, packages, support, integrity):
        try:
            result[group.__name__] = group()
            if group is integrity and result["integrity"]["integrity_code"] in (1, 3):
                errors.append("integrity")
                print("Unavailable integrity incomplete", flush=True)
        except (
            OSError,
            KeyError,
            IndexError,
            ValueError,
            RuntimeError,
            AttributeError,
            subprocess.SubprocessError,
        ) as exc:
            print("Unavailable", group.__name__, type(exc).__name__, flush=True)
            errors.append(group.__name__)
    write_json(STATE / "metrics.json", {"stamp": NOW, **result, "errors": errors}, 0o640)
    # The heartbeat account only needs timestamps and health flags.
    write_json(
        STATE / "status.json",
        {
            "stamp": NOW,
            "partial": bool(errors),
            "upgrade_errors": result.get("apt", {}).get("upgrade_errors", 0),
        },
        0o644,
    )
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    if sys.argv[1:] == ["kernels"]:
        kernel_job()
    elif sys.argv[1:] == ["logs"]:
        print(json.dumps(logs()))
    elif sys.argv[1:] == ["collect"]:
        collect()
    else:
        sys.exit(2)
