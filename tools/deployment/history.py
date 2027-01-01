"""Check local rotations and offsite backup evidence without starting any jobs."""

import datetime as dt
import json
import subprocess
import time

START = "7d4958e842da4a758f6c1cdc7b36dcc5"
DONE = "39f53479d3a045ac8e11786248231fbf"
FAILED = "be02cf6855d2428ba40df7e9d022f03d"


def latest(job):
    local = job in ("daily", "weekly")
    unit = ("rsnapshot@" if local else "r14s-backup@") + job + ".service"
    rows = subprocess.check_output(
        [
            "/usr/bin/journalctl",
            "-q",
            "--system",
            "--no-pager",
            "-o",
            "json",
            "--output-fields=_PID,_UID,_SYSTEMD_UNIT,UNIT,MESSAGE_ID,MESSAGE",
            "--since",
            "10 days ago",
            "-n",
            "256",
            "-u",
            unit,
        ],
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    good = failed = 0
    cause = "unknown"
    for row in rows.splitlines():
        item = json.loads(row)
        stamp = int(item["__REALTIME_TIMESTAMP"]) / 1e6
        if item.get("_PID") == "1" and item.get("UNIT") == unit:
            event = item.get("MESSAGE_ID")
            if event == START:
                cause = "unknown"
            elif event == DONE and local:
                good = stamp
            elif event == FAILED:
                failed = stamp
                if local:
                    date = dt.datetime.fromtimestamp(stamp, dt.UTC)
                    print(
                        f"Prior {job} failure at {date:%F %R} UTC. Likely cause: {cause}.",
                        flush=True,
                    )
        elif item.get("_SYSTEMD_UNIT") == unit and item.get("_UID") == "0":
            msg = item.get("MESSAGE")
            if not isinstance(msg, str):
                continue
            if not local and msg == f"r14s {job} successful":
                good = stamp
            if local:
                text = msg.lower()
                if "no space left" in text or "disk quota" in text:
                    cause = "insufficient space"
                elif "lockfile" in text or "another instance" in text:
                    cause = "lock contention"
                elif "permission denied" in text:
                    cause = "permission error"
                elif "vanished" in text:
                    cause = "source changed"
    if failed and failed >= good:
        raise RuntimeError(f"No successful {job} run after the last failure")
    return good


def check() -> None:
    try:
        stamps = {
            k: latest(k)
            for k in (
                "daily",
                "weekly",
                "mail",
                "full",
                "retention",
                "check",
                "initial",
            )
        }
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        raise RuntimeError("Cannot verify backup journal") from None

    now = time.time()
    for job, hours in (("daily", 30), ("weekly", 192), ("mail", 2), ("full", 30)):
        if not 0 <= now - stamps[job] < hours * 3600:
            raise RuntimeError(f"Missing or stale {job} backup")

    utc = dt.datetime.fromtimestamp(now, dt.UTC)
    for job, day in (("retention", 5), ("check", 6)):
        due = utc.replace(hour=8, minute=30, second=0, microsecond=0)
        due -= dt.timedelta(days=(utc.weekday() - day) % 7)
        if due > utc:
            due -= dt.timedelta(days=7)
        if due.timestamp() <= stamps[job] <= now:
            print(f"Weekly {job} succeeded.", flush=True)
        elif not stamps[job] and due.timestamp() < stamps["initial"] <= now:
            print(
                f"First weekly {job} not due yet. Initial verification succeeded.",
                flush=True,
            )
        else:
            raise RuntimeError(f"Missing weekly {job} success after the scheduled time")
    print(
        "Daily and weekly snapshots, remote mail and full backups are current.",
        flush=True,
    )
