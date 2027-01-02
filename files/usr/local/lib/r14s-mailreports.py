"""Only the sandboxed scanner reads mail. Nothing in a report is an instruction."""

import datetime as dt
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, make_msgid
from html import escape
from pathlib import Path
from typing import Literal, Never, NotRequired, TypedDict, overload
from zoneinfo import ZoneInfo

# Read-only Maildir bind mount visible only inside the scanner unit.
MAIL = Path("/mnt")
STATE = Path("/var/lib/r14s-mailreports")
ADDRESS = "bluew@r14s.ch"
DOMAIN = "r14s.ch"
SERVER = "107.173.250.218"
DAY = 86400
MAX = 2 * 1024 * 1024
FIELDS = (
    "dmarc",
    "mail",
    "local",
    "other",
    "other_aligned",
    "other_failed",
    "dkim_fail",
    "spf_fail",
    "local_fail",
    "local_dkim_fail",
    "tls",
    "sessions",
    "failed",
    "cert",
    "sts",
    "invalid",
)
RISK = ("local_dkim_fail", "other_failed", "local_fail", "failed", "invalid")
TARGET = re.compile(
    rb"(?im)^(?:To|Cc|Original-Recipient|Delivered-To|X-Original-To|Envelope-To):[^\r\n]*?(?<![\w.+-])(dmarc|tlsrpt)@r14s\.ch(?![\w.-])"
)


def check(ok: object) -> None:
    if not ok:
        raise ValueError("Invalid report")


def number(n: int | str) -> int:
    if isinstance(n, str):
        check(n.isascii() and n.isdigit() and len(n) <= 10)
        n = int(n)
    check(type(n) is int and 0 <= n <= 10**9)
    return n


def key(*values: str) -> str:
    check(all(isinstance(s, str) and 0 < len(s.strip()) <= 2048 for s in values))
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


ParsedReport = tuple[str, Counter[str], list[str]]


def dmarc(raw: bytes) -> ParsedReport:
    # UTF-8 only. Reject declarations before any XML expansion can happen.
    check(
        b"\0" not in raw
        and b"<!" not in re.sub(rb"<!--.*?-->", b"", raw, flags=re.DOTALL)
        and raw.count(b"<") < 35000
    )
    check(b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper())
    root = ET.fromstring(raw.decode("utf-8-sig"))
    for e in root.iter():
        e.tag = e.tag.rsplit("}", 1)[-1]
    check(
        root.tag == "feedback"
        and root.findtext("policy_published/domain", "").strip().lower() == DOMAIN
    )
    org = root.findtext("report_metadata/org_name", "").strip().lower()
    ident = key("dm", org, root.findtext("report_metadata/report_id", "").strip())
    counts = Counter(dmarc=1)
    sources = set()
    rows = root.findall("record/row")
    check(0 < len(rows) <= 2000)
    for row in rows:
        n = number(row.findtext("count", "").strip())
        addr = str(ipaddress.ip_address(row.findtext("source_ip", "").strip()))
        check("%" not in addr and len(addr) <= 45)
        dkim, spf = (
            row.findtext("policy_evaluated/" + x, "").strip().lower()
            for x in ("dkim", "spf")
        )
        check(n > 0 and dkim in ("pass", "fail") and spf in ("pass", "fail"))
        counts["mail"] += n
        if dkim != "pass":
            counts["dkim_fail"] += n
        if spf != "pass":
            counts["spf_fail"] += n
        failed = dkim == spf == "fail"
        if addr == SERVER:
            counts["local"] += n
            if dkim != "pass":
                counts["local_dkim_fail"] += n
            if failed:
                counts["local_fail"] += n
        else:
            sources.add(addr)
            counts["other"] += n
            counts["other_failed" if failed else "other_aligned"] += n
    return ident, counts, sorted(sources)[:12]


def tls(raw: bytes) -> ParsedReport:
    data = json.loads(raw.decode("utf-8-sig"))
    ident = key(
        "tls", data.get("organization-name", "").strip().lower(), data["report-id"]
    )
    counts = Counter(tls=1)
    matched = False
    for p in data["policies"]:
        if p["policy"]["policy-domain"].lower().rstrip(".") != DOMAIN:
            continue
        matched = True
        summary = p["summary"]
        failed = number(summary["total-failure-session-count"])
        counts["failed"] += failed
        counts["sessions"] += number(summary["total-successful-session-count"]) + failed
        for failure in p.get("failure-details", []):
            kind = failure["result-type"]
            n = number(failure["failed-session-count"])
            if kind.startswith("certificate-"):
                counts["cert"] += n
            elif kind.startswith("sts-"):
                counts["sts"] += n
    check(matched)
    return ident, counts, []


def expand(data: bytes) -> bytes:
    check(0 < len(data) <= MAX)
    if data.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
            data = f.read(MAX + 1)
    elif data.startswith(b"PK"):
        check(data.count(b"PK\x01\x02") <= 4)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            (item,) = z.infolist()
            check(
                item.file_size <= MAX
                and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            )
            with z.open(item) as f:
                data = f.read(MAX + 1)
    check(0 < len(data) <= MAX)
    return data


def parse(data: bytes, kind: bytes) -> ParsedReport:
    check(data.count(b"\nContent-Type:") < 80 and data.count(b"\n--") < 150)
    msg = BytesParser().parsebytes(data)
    for part in msg.walk():
        if part.is_multipart():
            continue
        if not (
            part.get_filename()
            or part.get_content_maintype() == "application"
            or part.get_content_subtype() in ("xml", "json")
        ):
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            raise ValueError("Invalid report")
        data = expand(payload)
        return dmarc(data) if kind == b"dmarc" else tls(data)
    raise ValueError("Missing report")


def messages(now: int) -> Iterator[tuple[bytes, bytes, str]]:
    # Only open recent regular files. Never write Maildir flags or follow symlinks.
    def problem(err: OSError) -> Never:
        raise err

    if not (MAIL / "Inbox/cur").is_dir():
        raise RuntimeError("Maildir unavailable")
    budget = 256 * 1024 * 1024
    for base, dirs, files, fd in os.fwalk(MAIL, onerror=problem, follow_symlinks=False):
        dirs[:] = [
            n
            for n in dirs
            if n.lower().strip(".") not in ("tmp", "trash", "drafts", "sent")
            and not n.startswith(".dovecot")
        ]
        if Path(base).name not in ("new", "cur"):
            continue
        dirs.clear()
        for file in files:
            try:
                info = os.stat(file, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_mtime < now - 30 * DAY:
                    continue
                handle = os.open(
                    file,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME,
                    dir_fd=fd,
                )
                with os.fdopen(handle, "rb") as f:
                    head = bytearray()
                    while len(head) < 16384:
                        line = f.readline(16384 - len(head))
                        head.extend(line)
                        if line in (b"\n", b"\r\n", b""):
                            break
                    head = bytes(head)
                    headers = re.split(rb"\r?\n\r?\n", head, maxsplit=1)[0]
                    hit = TARGET.search(re.sub(rb"\r?\n[ \t]+", b" ", headers))
                    if not hit:
                        continue
                    budget -= min(info.st_size, 2 * MAX)
                    if budget < 0:
                        raise RuntimeError("Report input budget reached")
                    data = (
                        head + f.read(2 * MAX - len(head))
                        if info.st_size <= 2 * MAX
                        else b""
                    )
                    yield hit[1].lower(), data, hashlib.sha256(head).hexdigest()
            except FileNotFoundError:
                continue


Records = dict[str, tuple[int, dict[str, int], list[str]]]


class Sent(TypedDict, total=False):
    weekly: int
    checked: int


@overload
def load(name: Literal["reports.json"]) -> Records: ...


@overload
def load(name: Literal["sent.json"]) -> Sent: ...


def load(name: str) -> Records | Sent:
    try:
        with (STATE / name).open("rb") as f:
            data = f.read(4 * MAX + 1)
    except FileNotFoundError:
        return {}
    check(len(data) <= 4 * MAX)
    content = json.loads(data)
    if name == "reports.json":
        return {key: tuple(row) for key, row in content.items()}
    return content


def store(name: str, data: Records | Sent) -> None:
    raw = json.dumps(data, separators=(",", ":")).encode()
    check(len(raw) <= 4 * MAX)
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as f:
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, STATE / name)
        finally:
            Path(f.name).unlink(missing_ok=True)


def scan(now: int) -> None:
    records = {
        k: v for k, v in load("reports.json").items() if now - 35 * DAY < v[0] <= now
    }
    for kind, data, badkey in messages(now):
        try:
            ident, counts, sources = parse(data, kind)
        except (
            ValueError,
            TypeError,
            LookupError,
            AttributeError,
            OverflowError,
            ET.ParseError,
            OSError,
            EOFError,
            zipfile.BadZipFile,
            zlib.error,
            RuntimeError,
            ArithmeticError,
        ):
            ident, counts, sources = badkey, {"invalid": 1}, []
        records.setdefault(ident, (now, counts, sources))
        check(len(records) <= 4096)
    store("reports.json", records)
    stats = Counter()
    for _, counts, _ in records.values():
        stats.update(counts)
    print(
        "35-day DMARC / TLS / unparsed report counts:",
        stats["dmarc"],
        stats["tls"],
        stats["invalid"],
    )


ZURICH = ZoneInfo("Europe/Zurich")
METRICS = Path("/var/lib/r14s-health/metrics.json")


def monday(now: int) -> int:
    local = dt.datetime.fromtimestamp(now, ZURICH)
    start = (local - dt.timedelta(days=local.weekday())).replace(
        hour=8, minute=0, second=0, microsecond=0
    )
    if start > local:
        start -= dt.timedelta(days=7)
    return int(start.timestamp())


def counted(n: int, word: str) -> str:
    return f"{n:,} {word}" + ("" if n == 1 else "s")


class Integrity(TypedDict):
    integrity_code: int
    no_checksums: int
    changed_names: NotRequired[list[str]]
    changed_count: NotRequired[int]


class Updates(TypedDict):
    upgrades: int
    upgrade_names: NotRequired[list[str]]
    upgrade_errors: NotRequired[int]
    apt_lists: int
    apt_done: int
    kernel_pending: int
    reboot: int


class Packages(TypedDict):
    restart_services: int
    restart_sessions: int
    service_names: NotRequired[list[str]]
    kernel_mismatch: NotRequired[int]


class Support(TypedDict):
    support_ended: int
    support_limited: int
    support_earlyend: int
    ended_names: NotRequired[list[str]]
    limited_names: NotRequired[list[str]]
    earlyend_names: NotRequired[list[str]]
    ended_count: NotRequired[int]
    limited_count: NotRequired[int]
    earlyend_count: NotRequired[int]


class Host(TypedDict):
    failed_units: int
    failed_names: NotRequired[list[str]]
    disk_percent: int
    inode_percent: int
    free_mib: NotRequired[int]
    days_web: int
    days_mail: int
    days_sts: int


class Metrics(TypedDict, total=False):
    stamp: int
    errors: list[str]
    mail_logs: dict[str, int]
    history: dict[str, int]
    host: Host
    integrity: Integrity
    apt: Updates
    packages: Packages
    support: Support


class Report:
    def __init__(self) -> None:
        self.problems: list[tuple[str, str]] = []
        self.review: list[tuple[str, str]] = []
        self.later: list[tuple[str, str]] = []
        self.normal: list[tuple[str, str]] = []
        self.unknown: list[tuple[str, str]] = []
        self.details: list[tuple[str, str]] = []

    def list_names(
        self,
        label: str,
        group: Integrity | Updates | Packages | Support | Host,
        key: str,
        total: int,
    ) -> None:
        entries = group.get(key, [])
        if not entries:
            return
        text = ", ".join(entries)
        if total > len(entries):
            text += f" (showing {len(entries)} of {total})"
        self.details.append((label, text))

    def mail(self, m: Counter[str]) -> None:
        incomplete = m["partial_logs"] or m["short_logs"]
        if incomplete:
            self.unknown.append(("Logs", "Some logs are missing this week."))
        if m["postfix_fatal"]:
            self.problems.append(
                ("Postfix", "A fatal error was logged. Check the mail log.")
            )
        if m["dkim_key_errors"]:
            self.problems.append(("DKIM", "OpenDKIM could not load its signing key."))
        failed = []
        for key, label in (
            ("remote_recipient_bounced", "outgoing bounces"),
            ("remote_recipient_expired", "expired deliveries"),
            ("local_recipient_bounced", "local bounces"),
            ("remote_tls_errors", "outgoing TLS errors"),
        ):
            if m[key]:
                failed.append(f"{label} ({m[key]:,})")
        if failed:
            self.problems.append(
                ("Delivery", "Check the mail log for " + ", ".join(failed) + ".")
            )
        delayed = sum(
            m[k]
            for k in (
                "local_recipient_deferred",
                "remote_recipient_deferred",
                "pipe_handoff_deferred",
            )
        )
        if delayed:
            self.review.append(
                (
                    "Mail queue",
                    "Mail was delayed this week. Check mailq for anything still waiting.",
                )
            )
        if (
            incomplete
            or failed
            or delayed
            or m["postfix_fatal"]
            or m["dkim_key_errors"]
        ):
            return
        missing = [
            label
            for key, label in (
                ("local_recipient_sent", "local delivery"),
                ("remote_recipient_sent", "outgoing mail"),
            )
            if not m[key]
        ]
        if missing:
            self.unknown.append(
                ("Mail", "No record of " + " or ".join(missing) + " this week.")
            )
        else:
            self.normal.append(
                ("Mail", "No bounces or delays logged in the last 7 days.")
            )

    def backups(self, history: dict[str, int], now: int) -> None:
        late = []
        initial = history.get("last_initial", 0)
        waiting = False
        for job, label, hours in (
            ("mail", "mail backup", 2),
            ("full", "full backup", 30),
            ("retention", "backup cleanup", 192),
            ("check", "restore test", 192),
            ("daily", "daily local backup", 30),
            ("weekly", "weekly local backup", 192),
        ):
            stamp = history.get("last_" + job, 0)
            if not stamp and job not in ("daily", "weekly"):
                stamp = initial
                waiting = True
            if not stamp or now - stamp > hours * 3600:
                late.append(label)
        if late:
            for job in late:
                self.problems.append(
                    ("Backups", f"{job.capitalize()} overdue. Check the last run.")
                )
        elif waiting:
            self.normal.append(
                ("Backups", "First restore test passed. No backups overdue.")
            )
        else:
            self.normal.append(("Backups", "Backups and restore test are up to date."))

    def packages(self, data: Metrics, now: int) -> None:
        if "integrity" in data:
            item = data["integrity"]
            self.list_names(
                "Package files", item, "changed_names", item.get("changed_count", 0)
            )
            if item["integrity_code"] & 2:
                self.review.append(
                    ("Package files", "Files changed or are missing. Run debsums -s.")
                )
            if item["integrity_code"] & 1:
                self.unknown.append(
                    ("Package files", "debsums could not check some packages.")
                )
            if item["no_checksums"]:
                self.unknown.append(("Checksums", "Some packages have no checksums."))
        if "apt" in data:
            a = data["apt"]
            self.list_names("Updates", a, "upgrade_names", a["upgrades"])
            if a.get("upgrade_errors"):
                self.problems.append(
                    (
                        "Updates",
                        "Automatic updates logged errors. Check unattended-upgrades.log.",
                    )
                )
            if now - min(a["apt_lists"], a["apt_done"]) > 48 * 3600:
                self.problems.append(
                    ("Updates", "Automatic update checks are overdue.")
                )
            if a["kernel_pending"]:
                self.later.append(("Kernel", "A kernel update is available."))
            elif a["upgrades"]:
                self.later.append(("Updates", "Package updates are available."))
            if a["reboot"]:
                self.later.append(("Reboot", "Debian requested a reboot."))
        if "packages" in data:
            p = data["packages"]
            self.list_names("Restarts", p, "service_names", p["restart_services"])
            restart = [
                counted(p["restart_" + k + "s"], k)
                for k in ("service", "session")
                if p["restart_" + k + "s"]
            ]
            if restart:
                self.later.append(
                    ("Restarts", " and ".join(restart) + " may need a restart.")
                )
            if p.get("kernel_mismatch") and not data.get("apt", {}).get("reboot"):
                self.later.append(
                    ("Kernel", "The running kernel differs from the expected version.")
                )
        if "support" in data:
            flags = data["support"]
            for key, label in (
                ("ended", "Support ended"),
                ("limited", "Limited support"),
                ("earlyend", "Ends early"),
            ):
                self.list_names(
                    label, flags, key + "_names", flags.get(key + "_count", 0)
                )
            if flags["support_ended"]:
                self.review.append(
                    ("Support", "Debian no longer supports some packages.")
                )
            if flags["support_limited"]:
                self.later.append(
                    ("Support", "Some packages have limited Debian support.")
                )
            if flags["support_earlyend"]:
                self.later.append(
                    ("Support", "Debian support ends early for some packages.")
                )

    def host(self, h: Host) -> None:
        self.list_names("Failed units", h, "failed_names", h["failed_units"])
        if "free_mib" in h:
            self.details.append(
                (
                    "Disk",
                    f"{h['disk_percent']}% used, {h['free_mib'] / 1024:.1f} GiB free",
                )
            )
        if h["inode_percent"] >= 75:
            self.details.append(("Inodes", f"{h['inode_percent']}% used"))
        if h["failed_units"]:
            self.problems.append(
                (
                    "Services",
                    counted(h["failed_units"], "systemd unit")
                    + " failed. Run systemctl --failed.",
                )
            )
        for key, label in (("disk_percent", "Disk"), ("inode_percent", "Inodes")):
            if h[key] >= 75:
                target = self.problems if h[key] >= 85 else self.review
                target.append(
                    (label, f"{h[key]}% used. Check what is taking up space.")
                )
        if not h["failed_units"] and max(h["disk_percent"], h["inode_percent"]) < 75:
            self.normal.append(("Server", "No failed services."))
        due = False
        expiry = {}
        for tag, label in (("web", "Web"), ("mail", "Mail"), ("sts", "MTA-STS")):
            days = h["days_" + tag]
            expiry.setdefault(days, []).append(label)
            if days < 21:
                due = True
                target = self.problems if days <= 14 else self.review
                status = (
                    "has expired"
                    if days < 0
                    else "expires within a day"
                    if not days
                    else "expires in " + counted(days, "day")
                )
                target.append(
                    ("Certificates", f"{label} certificate {status}. Check renewal.")
                )
        if not due:
            self.normal.append(("Certificates", "None expire in the next three weeks."))
        self.details.append(
            (
                "Certificates",
                ", ".join(
                    " / ".join(labels)
                    + " "
                    + (
                        "expired"
                        if days < 0
                        else "under a day left"
                        if not days
                        else counted(days, "day") + " left"
                    )
                    for days, labels in sorted(expiry.items())
                ),
            )
        )

    def digest(self, data: Metrics, now: int) -> None:
        if not data or not 0 <= now - data.get("stamp", 0) < 3600:
            self.review.append(
                (
                    "Server",
                    "Current figures are unavailable. Check r14s-health.service.",
                )
            )
            return
        if data["errors"]:
            self.review.append(
                ("Checks", "Some checks failed. See r14s-health.service.")
            )
        if "mail_logs" in data:
            self.mail(Counter(data["mail_logs"]))
        if "history" in data:
            self.backups(data["history"], now)
        self.packages(data, now)
        if "host" in data:
            self.host(data["host"])

    def security(self, t: Counter[str], weekly: bool) -> None:
        # A report from another server is a lead, not an independently verified failure.
        for key, label, detail in (
            ("local_fail", "DMARC", "Reported DMARC failures for this server"),
            (
                "local_dkim_fail",
                "DKIM",
                "Reported DKIM alignment failures for this server",
            ),
            ("other_failed", "DMARC", "Reported DMARC failures for other senders"),
            ("failed", "TLS", "Failed TLS sessions reported"),
            ("cert", "TLS", "Reported certificate errors"),
            ("sts", "MTA-STS", "Reported policy errors"),
            ("invalid", "Reports", "Unreadable or oversized reports"),
        ):
            if t[key]:
                self.review.append((label, f"{detail} ({t[key]:,})."))
        if t["other_aligned"]:
            self.review.append(
                (
                    "DMARC",
                    "A report lists another sender for r14s.ch. Check the source.",
                )
            )
        if t["spf_fail"] and not (t["local_fail"] or t["other_failed"]):
            self.review.append(
                ("SPF", "Reports show some mail passed DMARC through DKIM alone.")
            )
        if weekly:
            missing = [name for name in ("DMARC", "TLS") if not t[name.lower()]]
            if missing:
                self.unknown.append(
                    (
                        "Mail reports",
                        "No " + " or ".join(missing) + " reports received.",
                    )
                )

    def render(self, now: int) -> tuple[str, str]:
        date = dt.datetime.fromtimestamp(now, ZURICH).strftime("%d %b %Y, %H:%M %Z")
        plain = [f"r14s.ch  {date}"]
        html = [
            '<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1"></head>',
            '<body style="margin:0"><div style="font:15px/1.45 Arial,sans-serif;max-width:540px;padding:16px">',
            f"<div><strong>r14s.ch</strong> &nbsp; {escape(date)}</div>",
        ]
        for heading, rows, color in (
            ("Problems", self.problems, "#b42318"),
            ("Needs attention", self.review, "#b45309"),
            ("Next maintenance", self.later, "#64748b"),
            ("Normal", self.normal, "#15803d"),
            ("Missing data", self.unknown, "#94a3b8"),
            ("Details", self.details, None),
        ):
            if not rows:
                continue
            plain.extend(["", heading])
            if not color:
                html.append(
                    '<div style="margin-top:24px;border-top:1px solid #aaa;font-size:14px"><h2 style="font-size:15px;margin:12px 0 5px">Details</h2>'
                )
            else:
                html.append(
                    f'<h2 style="font-size:16px;margin:20px 0 5px;border-left:4px solid {color};padding-left:8px">{escape(heading)}</h2>'
                )
            html.append(
                '<table cellspacing="0" cellpadding="0" width="100%" style="font:inherit">'
            )
            for label, text in rows:
                plain.append(
                    textwrap.fill(
                        text,
                        width=72,
                        initial_indent=f"  {label:<17}"
                        if not color
                        else f"  {label:<15}",
                        subsequent_indent=" " * (19 if not color else 17),
                        break_on_hyphens=False,
                    )
                )
                html.append(
                    f'<tr><th scope="row" width="25%" align="left" valign="top" style="font-weight:normal;padding:3px 12px 3px 0">{escape(label)}</th>'
                    f'<td valign="top" style="padding:3px 0;overflow-wrap:anywhere">{escape(text)}</td></tr>'
                )
            html.append("</table>")
            if not color:
                html.append("</div>")
        html.append("</div></body></html>")
        return "\n".join(plain), "\n".join(html)


def read_metrics() -> Metrics:
    try:
        with METRICS.open("rb") as f:
            return json.loads(f.read(65536))
    except (OSError, ValueError):
        return {}


"""Additional rows for the existing weekly summary and its preview only."""


def operational_checks(report: Report, now: int) -> None:
    for label, name, age in (
        ("Daily review", "r14s-review", 30),
        ("Recovery", "r14s-restore-check", 2),
    ):
        try:
            with (Path("/var/lib") / name / "report.json").open("rb") as f:
                data = json.loads(f.read(32768))
            if not 0 <= now - data["stamp"] < age * 3600:
                raise ValueError
            for key, rows in (("critical", report.problems), ("review", report.review)):
                for item, text in data[key]:
                    rows.append((item, text))
            if name == "r14s-review":
                if not data["critical"] and not data["review"]:
                    report.normal.append(
                        ("Daily checks", "Configuration, DNS and mail checks passed.")
                    )
                if "storage" in data:
                    s = data["storage"]
                    report.details.append(
                        (
                            "Space used",
                            f"Local backups {s['snapshots'] / 1024:.1f} GiB, mail {s['mail']} MiB",
                        )
                    )
                if "bans_checked" in data and not data["bans_checked"]:
                    report.details.append(
                        ("Fail2ban", "No active bans to compare with firewall rules.")
                    )
            elif not data["critical"]:
                result = data["restore"]
                dates = [
                    dt.datetime.fromtimestamp(result[k], ZURICH).strftime("%d %b")
                    for k in ("config_at", "sample_at")
                ]
                report.details.append(
                    (
                        "Last restores",
                        f"Configuration {dates[0]}, mail sample {dates[1]}",
                    )
                )
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            report.unknown.append(
                (label, "No recent result. Check " + name + ".service.")
            )


def compose(
    records: Records,
    sent: Sent,
    now: int,
    preview: str | None = None,
    metrics: Metrics | None = None,
) -> tuple[EmailMessage, Sent] | None:
    last = sent.get("weekly", 0)
    weekly = bool(preview) or last < monday(now)
    totals = Counter()
    risk = False
    for stamp, counts, _ in records.values():
        if stamp <= last and not preview:
            continue
        if preview and stamp < now - 7 * DAY:
            continue
        totals.update({k: number(counts[k]) for k in FIELDS if k in counts})
        if stamp > sent.get("checked", 0) and any(counts.get(k) for k in RISK):
            risk = True
    if not weekly and not risk:
        return None
    title = "Weekly server health" if weekly else "Mail security alert"
    if weekly and risk:
        title += " and mail alert"
    if preview:
        check(re.fullmatch("[0-9a-f]{12}", preview))
        title = "Phase 7B preview " + preview
    report = Report()
    if weekly:
        report.digest(read_metrics() if metrics is None else metrics, now)
    if weekly:
        operational_checks(report, now)
    report.security(totals, weekly)
    if weekly and not preview and not risk:
        if report.problems:
            title += " - " + counted(len(report.problems), "problem")
        elif report.review:
            title += " - " + counted(len(report.review), "item") + " to check"
        elif report.later:
            title += " - routine maintenance"
    plain, html = report.render(now)
    msg = EmailMessage()
    msg["From"] = msg["To"] = ADDRESS
    msg["Date"] = formatdate()
    msg["Message-ID"] = make_msgid(domain=DOMAIN)
    msg["Auto-Submitted"] = "auto-generated"
    msg["Subject"] = "[r14s.ch] " + title
    msg.set_content(plain)
    msg.add_alternative(html, subtype="html")
    return msg, {"checked": now, "weekly": now if weekly else last}


def scan_isolated(now: int) -> None:
    # Stop before looking at any mail if systemd skipped the sandbox.
    if (
        os.geteuid() == 0
        or os.access("/home/bluew", os.R_OK)
        or not (os.statvfs(MAIL).f_flag & os.ST_RDONLY)
        or not os.access(STATE, os.W_OK)
    ):
        raise PermissionError("Unsafe report service environment")
    scan(now)


def notify(now: int, preview: str | None = None) -> None:
    result = compose(load("reports.json"), load("sent.json"), now, preview)
    if result:
        msg, sent = result
        subprocess.run(
            ["/usr/sbin/sendmail", "-i", "-f", ADDRESS, ADDRESS],
            input=msg.as_bytes(),
            timeout=30,
            check=True,
        )
        if not preview:
            store("sent.json", sent)
            if sent["weekly"] == now:
                print("r14s weekly summary submitted", flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "preview":
            notify(int(time.time()), sys.argv[2])
        else:
            {"scan": scan_isolated, "notify": notify}[sys.argv[1]](int(time.time()))
    except Exception as err:  # noqa: BLE001 - do not disclose raw mail in the journal
        sys.exit("Report processing stopped: " + type(err).__name__)
