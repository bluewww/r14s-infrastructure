"""Compare committed files. Query the fixed production baseline only on request."""

import argparse
import hashlib
import inspect
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from xml.etree import ElementTree

from tools import catalog
from tools.controller import release

ZONE = "/etc/firewalld/zones/public.xml"


def git(*args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        cwd=catalog.ROOT,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        stderr=subprocess.DEVNULL,
        timeout=20,
    )


def revision(ref: str) -> str:
    return (
        git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
        .decode()
        .strip()
    )


def reporting(ref: str = "HEAD") -> release.ReportingRelease:
    report = release.parse(git("show", ref + ":" + release.DEFINITION))
    for commit in (report.audited, report.approved, report.rollback):
        if revision(commit) != commit:
            raise ValueError("Release pins must identify commits directly")
    return report


def read_tree(rev: str) -> catalog.Catalog:
    entries = {}
    for row in git("ls-tree", "-rz", rev, "--", "files").split(b"\0")[:-1]:
        meta, name = row.decode().split("\t", 1)
        path = name.removeprefix("files")
        if not meta.startswith(("100644 blob ", "100755 blob ")):
            raise ValueError("Unsafe managed path")
        entries[path] = catalog.Entry(
            catalog.managed_mode(path),
            hashlib.sha256(git("show", rev + ":" + name)).hexdigest(),
        )
    code = git("show", rev + ":files" + catalog.WORKER)
    for path, data in catalog.render(entries, code).items():
        name = path.relative_to(catalog.ROOT).as_posix()
        if git("show", rev + ":" + name) != data:
            raise ValueError(f"Stale {name} in {rev[:12]}")
    return entries


def services(raw: bytes | str) -> list[str] | None:
    root = ElementTree.fromstring(raw)
    if root.tag != "zone" or root.attrib or (root.text or "").strip():
        return None
    names = []
    for child in root:
        if len(child) or (child.tail or "").strip():
            return None
        if child.tag in ("short", "description") and not child.attrib:
            continue
        if (
            child.tag != "service"
            or set(child.attrib) != {"name"}
            or (child.text or "").strip()
        ):
            return None
        names.append(child.attrib["name"])
    return sorted(names)


def probe(
    entries: Mapping[str, dict[str, str] | None], zone: str, expected: list[str] | None
) -> str:
    import os
    import stat

    result = ""
    for name, meta in entries.items():
        path = Path(name)
        if meta is None:
            result += "M" if os.path.lexists(path) else "="
            continue
        try:
            st = path.lstat()
            if (
                path.resolve() != path
                or not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid
                or st.st_gid
                or st.st_size >= 2000000
                or os.listxattr(path)
                or stat.S_IMODE(st.st_mode) != int(meta["mode"], 8)
            ):
                result += "M"
                continue
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() == meta["sha256"]:
                result += "="
            elif name == zone and expected and services(raw) == expected:
                result += "~"
            else:
                result += "D"
        except (OSError, RuntimeError, ElementTree.ParseError, LookupError, ValueError):
            result += "?"
    return result


def committed(
    changes: dict[str, dict[str, str]], revision: str
) -> dict[str, dict[str, str]]:
    import json
    import os
    import stat

    record = Path("/var/lib/r14s-deploy/transaction.json")
    if not os.path.lexists(record):
        return {}
    info = record.lstat()
    if (
        record.resolve() != record
        or info.st_uid
        or info.st_mode != stat.S_IFREG | 0o600
        or info.st_size > 1000000
    ):
        raise ValueError("Unsafe deployment record")
    data = json.loads(record.read_bytes())
    if "timer" in data or data.get("revision") != revision:
        raise ValueError("Pending or unknown deployment")
    print("RELEASE", revision)
    return changes


def maintenance_state(
    revision: str,
    changes: dict[str, dict[str, str] | None],
    previous: bool,
    name: str = "phase9e",
) -> dict[str, dict[str, str] | None]:
    import os
    import stat

    path = Path(f"/var/lib/r14s-deploy/{name}.state")
    if not os.path.lexists(path):
        return {}
    info = path.lstat()
    if (
        not previous
        or path.resolve() != path
        or info.st_uid
        or info.st_gid
        or info.st_mode != stat.S_IFREG | 0o600
        or info.st_nlink != 1
        or info.st_size != 40
        or path.read_text() != revision
    ):
        raise ValueError("Unsafe or pending maintenance release")
    print("RELEASE", revision)
    return changes


def probe_source(
    revision: str,
    *,
    approved: str | None = None,
    candidate: str | None = None,
    scripts: str | None = None,
) -> tuple[list[str], str]:
    hostname = "trashbox" if approved else "r14s-lab"
    entries = read_tree(revision)
    entries.update(
        {name: catalog.Entry("0644", pin) for name, pin in catalog.PRIVATE.items()}
    )
    expected = services(git("show", revision + ":files" + ZONE))
    update = ""
    if approved:
        changes = {
            name: meta
            for name, meta in read_tree(approved).items()
            if entries[name] != meta
        }
        update = (
            inspect.getsource(committed)
            + f"previous = committed({catalog.as_dict(changes)!r},{approved!r})\n"
            + "entries.update(previous)\n"
        )
        if candidate:
            latest = read_tree(candidate)
            current = read_tree(approved)
            replacements = catalog.as_dict(
                {k: v for k, v in latest.items() if current[k] != v}
            )
            delta = {**replacements, **dict.fromkeys(current.keys() - latest.keys())}
            update += inspect.getsource(maintenance_state) + (
                f"phase9e = maintenance_state({candidate!r},{delta!r},bool(previous))\n"
                "entries.update(phase9e)\n"
            )
            if scripts:
                after = read_tree(scripts)
                if latest.keys() != after.keys():
                    raise ValueError("Script update must preserve managed paths")
                revised = catalog.as_dict(
                    {p: v for p, v in after.items() if latest[p] != v}
                )
                update += (
                    f"entries.update(maintenance_state({scripts!r},{revised!r},"
                    "bool(phase9e),'scripts'))\n"
                )
    code = (
        "import hashlib,socket,sys\n"
        "from collections.abc import Mapping\n"
        "from pathlib import Path\n"
        "from xml.etree import ElementTree\n"
        f"if socket.gethostname() != {hostname!r}: sys.exit(1)\n"
        + inspect.getsource(services)
        + inspect.getsource(probe)
        + f"entries = {catalog.as_dict(entries)!r}\n"
        + update
        + f"print('\\nR14S', probe(entries,{ZONE!r},{expected!r}))"
    )
    return list(entries), code


def production(report: release.ReportingRelease) -> tuple[str, int]:
    if not sys.stdin.isatty():
        raise ValueError("Use an interactive terminal for sudo")
    from tools.controller import maintenance

    candidate = maintenance.PHASE9E if maintenance.enabled() else None
    scripts = maintenance.definition()["revision"] if candidate else None
    entries, code = probe_source(
        report.audited, approved=report.approved, candidate=candidate, scripts=scripts
    )
    command = shlex.join(
        ["sudo", "-p", "SUDO\n", "--", "/usr/bin/python3", "-IB", "-c", code]
    )
    ssh = [
        "/usr/bin/ssh",
        "-t",
        "-F",
        "/dev/null",
        "-i",
        str(Path.home() / ".ssh/key-r14s"),
        "-oIdentitiesOnly=yes",
        "-oStrictHostKeyChecking=yes",
        "-oUpdateHostKeys=no",
        "-oClearAllForwardings=yes",
        "-oForwardAgent=no",
        "-oConnectTimeout=12",
        "bluew@r14s.ch",
        command,
    ]
    rows = []
    base = report.audited
    with subprocess.Popen(ssh, stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            if line.strip() == b"SUDO":
                print("sudo password on r14s.ch", file=sys.stderr, flush=True)
            elif line.strip() == b"RELEASE " + report.approved.encode():
                base = report.approved
            elif candidate and line.strip() == b"RELEASE " + candidate.encode():
                base = candidate
            elif scripts and line.strip() == b"RELEASE " + scripts.encode():
                base = scripts
            elif line.startswith(b"R14S "):
                rows.append(line[5:].strip())
    if (
        proc.returncode
        or len(rows) != 1
        or len(rows[0]) != len(entries)
        or not re.fullmatch(rb"[M=D?~]+", rows[0])
    ):
        raise ValueError("Production check incomplete")
    reasons = {
        "M": "permissions or type",
        "D": "content",
        "?": "missing or unreadable",
        "~": "equivalent firewall rules",
    }
    for path, state in zip(entries, rows[0].decode()):
        if state != "=":
            print("Live", path, reasons[state])
    drift = sum(c not in b"=~" for c in rows[0])
    print(f"Production checked {len(entries)} paths. Differences found {drift}.")
    return base, int(bool(drift))


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="infra", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("action", choices=["status", "diff"])
    parser.add_argument("--base")
    parser.add_argument("--target", default="HEAD")
    parser.add_argument(
        "--production",
        action="store_true",
        help="check the installed release over SSH using sudo",
    )
    opts = parser.parse_args(args)
    try:
        report = reporting()
        base = report.audited if opts.base is None else revision(opts.base)
        target = revision(opts.target)
        if opts.production and base != report.audited:
            raise ValueError("Production requires the audited baseline")
        if opts.production:
            base, result = production(report)
            from tools.controller import versions

            installed = versions.find(base)
            if installed:
                print("Recorded release" if result else "Production", installed.label())
        before = read_tree(base)
        after = read_tree(target) if target != base else before
        print(f"Git {base[:12]} -> {target[:12]} (committed files only)")
        changed = []
        for path in sorted(before.keys() | after.keys()):
            old, new = before.get(path), after.get(path)
            if old == new:
                continue
            kind = "add" if not old else "remove" if not new else "change"
            labels = [
                m.mode + " " + m.sha256[:12] if m else "absent" for m in (old, new)
            ]
            print(kind, path, " -> ".join(labels))
            changed.append("files" + path)
        print(f"Planned changes {len(changed)}.")
        if changed and opts.action == "diff":
            text = git(
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                base,
                target,
                "--",
                *changed,
            ).decode()
            if any(not c.isprintable() and c not in "\n\t" for c in text):
                raise ValueError("Non-printable diff")
            print(text, end="")
        if opts.production:
            return result
        print("Offline. Production was not checked.")
        return 0
    except (
        OSError,
        subprocess.SubprocessError,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        ElementTree.ParseError,
    ) as exc:
        print(
            (
                str(exc)
                if type(exc) is ValueError
                else "Cannot verify Git revisions or inventory."
            ),
            file=sys.stderr,
        )
        return 2
