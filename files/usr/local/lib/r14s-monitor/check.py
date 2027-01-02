"""Monitor r14s.ch. All diagnostic details stay on the host."""

import datetime as dt
import http.client
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

MAIL = "mail.r14s.ch"
DAY = 86400
HOUR = 3600
SERVICES = (
    "postfix@-",
    "dovecot",
    "opendkim",
    "spamd",
    "nginx",
    "ssh",
    "firewalld",
    "fail2ban",
    "systemd-timesyncd",
)
UPDATES = ("apt-daily", "apt-daily-upgrade", "certbot")
RESTIC = {"mail": 2, "full": 30, "check": 192, "retention": 192}
LOCAL = {"daily": 30, "weekly": 192}
URL = re.compile(
    r"https://(?:uptime\.betterstack\.com|incidents\.betterstack\.com|betteruptime\.com)/api/v1/heartbeat/[a-zA-Z0-9_-]{8,}"
)
PORTS = (25, 465, 587, 993, 443)
CHECK_ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    subprocess.SubprocessError,
    http.client.HTTPException,
    smtplib.SMTPException,
)


class ProbeError(ValueError):
    """Only fixed diagnostic labels, never command output."""


def cmd(*args: str) -> str:
    try:
        result = subprocess.run(
            args, timeout=12, stdin=subprocess.DEVNULL, capture_output=True, check=False
        )
    except subprocess.TimeoutExpired:
        raise ProbeError("timeout") from None
    except OSError as exc:
        raise ProbeError(f"os-error-{exc.errno}") from None
    if result.returncode:
        for pattern, reason in (
            (b"Failed to connect to bus", "bus-connection"),
            (b"Permission denied", "permission-denied"),
            (b"Access denied", "access-denied"),
            (b"not found", "not-found"),
        ):
            if pattern in result.stderr:
                raise ProbeError(reason)
        raise ProbeError(f"exit-{result.returncode}")
    return result.stdout.decode("utf-8", "replace").strip()


def require(value: object) -> None:
    if not value:
        raise ValueError("check failed")


Check = tuple[str, Callable[[], None]]


def collect(checks: list[Check]) -> list[str]:
    failures = []
    for name, check in checks:
        try:
            check()
        except ProbeError as exc:
            failures.append(f"{name}-{exc}")
        except CHECK_ERRORS:
            failures.append(name)
    return failures


class LoopbackSMTP(smtplib.SMTP):
    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)


def certificate(sock: socket.socket | None) -> None:
    if not isinstance(sock, ssl.SSLSocket):
        raise ValueError("missing TLS socket")
    cert = sock.getpeercert()
    expires = cert.get("notAfter") if cert else None
    require(
        isinstance(expires, str)
        and ssl.cert_time_to_seconds(expires) - time.time() > 14 * DAY
    )


def tls_check(port: int, external: bool = False) -> None:
    name = "r14s.ch" if port == 443 else MAIL
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if port in (25, 587):
        client = smtplib.SMTP if external else LoopbackSMTP
        smtp = client(name, port, timeout=6, local_hostname="r14s.ch")
        try:
            require(smtp.ehlo()[0] == 250)
            require(smtp.has_extn("starttls") and not smtp.has_extn("auth"))
            require(smtp.starttls(context=ctx)[0] == 220)
            certificate(smtp.sock)
            require(smtp.ehlo()[0] == 250)
            if port == 587:
                require(smtp.has_extn("auth"))
            smtp.quit()
        finally:
            smtp.close()
    else:
        addr = name if external else "127.0.0.1"
        with (
            socket.create_connection((addr, port), timeout=6) as sock,
            ctx.wrap_socket(sock, server_hostname=name) as tls,
        ):
            certificate(tls)
            if port == 465:
                with tls.makefile("rb") as stream:
                    require(stream.readline(2048).startswith(b"220"))
                    tls.sendall(b"EHLO r14s.ch\r\n")
                    auth = False
                    for _ in range(60):
                        line = stream.readline(2048).upper()
                        require(line.startswith(b"250"))
                        auth |= line[4:].startswith(b"AUTH ")
                        if line.startswith(b"250 "):
                            break
                    require(auth and line.startswith(b"250 "))
                    tls.sendall(b"QUIT\r\n")
                    stream.readline(2048)
            elif port == 993:
                with tls.makefile("rb") as stream:
                    require(stream.readline(4096).upper().startswith(b"* OK"))
                    tls.sendall(b"A1 LOGOUT\r\n")
                    stream.readline(4096)


def network(external: bool = False) -> list[str]:
    return collect([(f"tls-{p}", lambda p=p: tls_check(p, external)) for p in PORTS])


def check_queue() -> None:
    jobs = [json.loads(line) for line in cmd("/usr/sbin/postqueue", "-j").splitlines()]
    require(len(jobs) <= 20)
    require(
        not any(
            j["queue_name"] == "deferred"
            and time.time() - int(j["arrival_time"]) > HOUR
            for j in jobs
        )
    )


def notify_disk(level: str, disk: int, inodes: int, available: int) -> None:
    path = Path(os.environ["STATE_DIRECTORY"]) / "disk"
    try:
        previous = path.read_text().strip()
    except FileNotFoundError:
        previous = "healthy"
    require(previous in ("healthy", "warning", "critical"))
    if level == previous or (previous == "critical" and level == "warning"):
        return

    title = "recovered" if level == "healthy" else level
    recipient = "bluew@r14s.ch"
    message = (
        f"From: {recipient}\nTo: {recipient}\n"
        f"Subject: r14s.ch disk {title}\n\n"
        f"Disk used: {disk}% on /\n"
        f"Available: {available} MiB\n"
        f"Inodes used: {inodes}%\n"
    )
    pending = path.with_suffix(".new")
    pending.write_text(level + "\n")
    subprocess.run(
        ["/usr/sbin/sendmail", "-i", "-f", recipient, recipient],
        input=message.encode("ascii"),
        capture_output=True,
        timeout=12,
        check=True,
    )
    pending.replace(path)


def filesystem(notify: bool = False) -> None:
    s = os.statvfs("/")
    used = s.f_blocks - s.f_bfree
    require(used + s.f_bavail > 0)
    disk = 100 * used // (used + s.f_bavail)
    inodes = 100 * (s.f_files - s.f_favail) // s.f_files if s.f_files else 0
    high = max(disk, inodes)
    level = "critical" if high >= 90 else "warning" if high >= 85 else "healthy"
    if notify:
        notify_disk(level, disk, inodes, s.f_bavail * s.f_frsize // 1048576)
    require(level == "healthy")


def check_units(names: list[str]) -> dict[str, dict[str, str]]:
    raw = cmd(
        "/usr/bin/systemctl",
        "--system",
        "show",
        "--no-pager",
        "-p",
        "Id,ActiveState,Result,ExecMainExitTimestamp",
        *names,
    )
    units = {}
    for block in raw.split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if "Id" not in props:
            raise ProbeError("missing-id")
        units[props["Id"]] = props
    return units


def running(props: dict[str, str]) -> None:
    require(props["ActiveState"] in ("active", "reloading"))


def fresh(stamp: float, hours: int) -> None:
    require(-300 <= time.time() - stamp <= hours * HOUR)


def failed_units() -> None:
    # The backup heartbeat reports backup problems. A duplicate outage warning
    # would obscure whether the mail service itself was also affected.
    lines = cmd(
        "/usr/bin/systemctl",
        "--system",
        "--failed",
        "--no-legend",
        "--plain",
        "--no-pager",
    )
    for line in lines.splitlines():
        unit = line.split()[0]
        if unit == "r14s-restore-check.service":
            continue
        if not unit.startswith(("r14s-monitor-", "r14s-backup@", "rsnapshot@")):
            raise ValueError("failed unit")


def sts() -> None:
    name = "mta-sts.r14s.ch"
    with (
        socket.create_connection(("127.0.0.1", 443), timeout=6) as raw,
        ssl.create_default_context().wrap_socket(raw, server_hostname=name) as sock,
    ):
        certificate(sock)
        sock.sendall(
            b"GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.r14s.ch\r\nConnection: close\r\n\r\n"
        )
        with http.client.HTTPResponse(sock) as resp:
            resp.begin()
            require(
                resp.status == 200 and resp.headers.get_content_type() == "text/plain"
            )
            require(
                resp.read(1024).replace(b"\r\n", b"\n")
                == b"version: STSv1\nmode: testing\nmx: mail.r14s.ch\nmax_age: 86400\n"
            )


def report_runs() -> None:
    # Use trusted journal metadata for health, never user-owned mail or report files.
    for unit in ("r14s-mailreports-scan.service", "r14s-mailreports.service"):
        fresh(journal_time(unit), 30)
    now = time.time()
    local = dt.datetime.fromtimestamp(now, ZoneInfo("Europe/Zurich"))
    due = (local - dt.timedelta(days=local.weekday())).replace(
        hour=8, minute=0, second=0, microsecond=0
    )
    if local < due + dt.timedelta(hours=2):
        due -= dt.timedelta(days=7)
    if (
        Path("/etc/systemd/system/r14s-mailreports.timer").stat().st_mtime
        < due.timestamp()
    ):
        record = cmd(
            "/usr/bin/journalctl",
            "--system",
            "--quiet",
            "--no-pager",
            "-n",
            "1",
            "-o",
            "json",
            "--output-fields=__REALTIME_TIMESTAMP",
            "_SYSTEMD_UNIT=r14s-mailreports.service",
            "MESSAGE=r14s weekly summary submitted",
        )
        require(
            record
            and int(json.loads(record)["__REALTIME_TIMESTAMP"]) / 1e6 >= due.timestamp()
        )


def maintenance() -> None:
    status = json.loads(Path("/var/lib/r14s-health/status.json").read_text())
    fresh(status["stamp"], 30)
    require(not status["partial"] and not status["upgrade_errors"])


def host(notify: bool) -> list[str]:
    services = [s + ".service" for s in SERVICES]
    timers = [s + ".timer" for s in UPDATES] + [
        "r14s-mailreports.timer",
        "logrotate.timer",
        "spamassassin-maintenance.timer",
        "etckeeper.timer",
    ]
    units = check_units(services + timers)
    checks: list[Check] = [
        (s, lambda s=s: running(units[s])) for s in services + timers
    ]
    checks += [
        ("mta-sts", sts),
        ("disk-or-inodes", lambda: filesystem(notify)),
        ("mail-queue", check_queue),
        (
            "clock",
            lambda: require(
                cmd("/usr/bin/timedatectl", "show", "-p", "NTPSynchronized", "--value")
                == "yes"
            ),
        ),
        ("failed-units", failed_units),
    ]
    for name in ("update", "unattended-upgrades"):
        path = Path("/var/lib/apt/periodic") / (name + "-stamp")
        checks.append(
            (name + "-stale", lambda path=path: fresh(path.stat().st_mtime, 48))
        )
    return collect(checks) + network()


def result_time(props: dict[str, str]) -> int:
    if props.get("Result") != "success" or props.get("ActiveState") != "inactive":
        return 0
    text = props.get("ExecMainExitTimestamp", "")
    return int(cmd("/usr/bin/date", "-d", text, "+%s")) if text else 0


def journal_time(unit: str) -> float:
    # Only ask for the timestamp of a completed one-shot, never general log text.
    if not unit.startswith("r14s-backup@"):
        match = [
            "_PID=1",
            "UNIT=" + unit,
            "MESSAGE_ID=39f53479d3a045ac8e11786248231fbf",
        ]
    else:
        job = unit.split("@")[1].split(".")[0]
        match = ["_SYSTEMD_UNIT=" + unit, "MESSAGE=r14s " + job + " successful"]
    line = cmd(
        "/usr/bin/journalctl",
        "--system",
        "--quiet",
        "--no-pager",
        "-n",
        "1",
        "-o",
        "json",
        "--output-fields=__REALTIME_TIMESTAMP",
        *match,
    )
    return int(json.loads(line)["__REALTIME_TIMESTAMP"]) / 1e6 if line else 0


def backups() -> list[str]:
    jobs = [("rsnapshot", k, v) for k, v in LOCAL.items()]
    jobs.extend(("r14s-backup", k, v) for k, v in RESTIC.items())
    names = [f"{prefix}@{job}.service" for prefix, job, _ in jobs]
    names += [f"{prefix}-{job}.timer" for prefix, job, _ in jobs]
    units = check_units(names)

    def evaluate(prefix: str, job: str, hours: int) -> None:
        running(units[f"{prefix}-{job}.timer"])
        unit = f"{prefix}@{job}.service"
        props = units[unit]
        require(props["ActiveState"] != "failed" and props["Result"] == "success")
        stamp = result_time(props) or journal_time(unit)
        if not stamp and prefix == "r14s-backup":
            # The initial job included a full backup, integrity check and sample
            # restore. Allow one schedule interval for the first maintenance run.
            stamp = journal_time("r14s-backup@initial.service")
        require(stamp > 0)
        fresh(stamp, hours)

    return collect(
        [
            (prefix + "-" + job, lambda p=prefix, j=job, h=hours: evaluate(p, j, h))
            for prefix, job, hours in jobs
        ]
        + [("report-overdue", report_runs), ("maintenance-health", maintenance)]
        + [
            (
                "maintenance-" + service,
                lambda s=service, h=limit: fresh(journal_time(s + ".service"), h),
            )
            for service, limit in (
                ("certbot", 36),
                ("logrotate", 48),
                ("apt-daily-upgrade", 48),
                ("spamassassin-maintenance", 48),
                ("etckeeper", 48),
            )
        ]
    )


def send(path: Path) -> None:
    url = path.read_text().strip()
    require(URL.fullmatch(url))
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError("check failed")
    conn = http.client.HTTPSConnection(parts.hostname, timeout=10)
    try:
        conn.request("GET", parts.path)
        response = conn.getresponse()
        require(200 <= response.status < 300)
    finally:
        conn.close()


def assurance(job: str) -> None:
    host_job = job == "host"
    name = "r14s-review" if host_job else "r14s-restore-check"
    names = [name + ".timer"]
    if not host_job:
        names.append(name + ".service")
    units = check_units(names)
    running(units[name + ".timer"])
    if not host_job:
        props = units[name + ".service"]
        require(props["ActiveState"] != "failed" and props["Result"] == "success")
    data = json.loads((Path("/var/lib") / name / "status.json").read_text())
    fresh(data["stamp"], 30 if host_job else 2)
    require(data["ok"] is True)
    if host_job and float(Path("/proc/uptime").read_text().split()[0]) > 1200:
        require(
            data["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        )


def main(args: list[str]) -> int:
    if args == ["external"]:
        errors = network(True)
        print("External SMTP/IMAP/HTTPS:", ", ".join(errors) or "OK")
        return int(bool(errors))
    job, mode = args
    require(job in ("host", "backup") and mode in ("test", "send"))
    try:
        errors = host(mode == "send") if job == "host" else backups()
        errors += collect(
            [
                (
                    "daily-review" if job == "host" else "restore-check",
                    lambda: assurance(job),
                )
            ]
        )
    except ProbeError as exc:
        errors = [f"systemctl-show-{exc}"]
    except CHECK_ERRORS:
        errors = ["collector-error"]
    if errors:
        print(job, "withheld:", ", ".join(errors), flush=True)
        return 1
    if mode == "send":
        try:
            send(Path(os.environ["CREDENTIALS_DIRECTORY"]) / "url")
        except CHECK_ERRORS:
            print(job, "heartbeat delivery failed", flush=True)
            return 1
    print(job, "heartbeat accepted" if mode == "send" else "checks passed", flush=True)
    return 0


if __name__ == "__main__":
    os.environ.update(LC_ALL="C", TZ="UTC")
    time.tzset()
    sys.exit(main(sys.argv[1:]))
