"""Package the reviewed reporting change. Keep the rollback path independent of Git."""

import ast
import base64
import hashlib
import json
import os
import secrets
import shlex
import sys
import zlib
from dataclasses import dataclass
from typing import Literal

from tools.controller import observe, release, transport, upgrade

Action = Literal["deploy", "verify", "rollback"]


def helpers(current: str, report: release.ReportingRelease) -> dict[str, str]:
    controller = observe.git("show", current + ":tools/controller/transaction.py")
    if hashlib.sha256(controller).hexdigest() != report.controller_sha256:
        raise RuntimeError("Unreviewed controller transaction.py")
    sources = {}
    for name, digest in report.helpers.items():
        if name == "transaction.py":
            raw = observe.git("show", report.rollback + ":tools/transaction.py")
        else:
            raw = observe.git("show", current + ":tools/deployment/" + name)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError(f"Unreviewed reporting helper {name}")
        code = raw.decode()
        try:
            ast.parse(code, filename=name, feature_version=(3, 11))
        except SyntaxError as exc:
            raise ValueError(f"Invalid Python 3.11 syntax in {name}") from exc
        sources[name] = code
    return sources


@dataclass(frozen=True, slots=True)
class Package:
    report: release.ReportingRelease
    sources: dict[str, str]
    before: dict[str, str]
    after: dict[str, str]


def prepare() -> Package:
    if observe.git("status", "--porcelain"):
        raise RuntimeError("Expected a clean checkout")
    current = observe.revision("HEAD")
    report = observe.reporting(current)
    if observe.read_tree(current) != observe.read_tree(report.approved):
        raise RuntimeError("Managed files at HEAD differ from the reviewed report")
    candidate = upgrade.plan(report.audited, report.approved)
    sources = helpers(current, report)
    before = {
        p: observe.git("show", report.audited + ":files" + p).decode()
        for p in report.paths
    }
    after = {p: candidate[p].decode() for p in report.paths}
    return Package(report, sources, before, after)


def build(
    package: Package,
    token: str,
    client_test: bool = False,
    *,
    verify_only: bool = False,
) -> str:
    sources = package.sources
    data = dict(
        engine=sources["transaction.py"],
        mail=sources["aliascheck.py" if client_test else "localmail.py"],
        client_test=client_test,
        verify_only=verify_only,
        server=sources["live.py"],
        before=package.before,
        after=package.after,
        revision=package.report.approved,
    )
    packed = base64.b64encode(zlib.compress(json.dumps(data).encode(), 9)).decode()
    program = f"""import base64,json,zlib
payload = json.loads(zlib.decompress(base64.b64decode({packed!r})))
exec(compile(payload.pop("server"), "live.py", "exec"))
try:
    main(payload, {token!r})
except RuntimeError as exc:
    raise SystemExit(str(exc)) from None
except Exception as exc:
    raise SystemExit("Deployment stopped: " + type(exc).__name__) from None
"""
    command = shlex.join(["sudo", "--", "/usr/bin/python3", "-IBu", "-c", program])
    if len(command.encode()) > 120000:
        raise RuntimeError("Deployment exceeds SSH command size limit")
    return command


def check() -> None:
    package = prepare()
    token = "0" * 32
    build(package, token)
    build(package, token, client_test=True)
    build(package, token, verify_only=True)
    report = package.report
    print(f"Reporting release {report.audited[:12]} -> {report.approved[:12]}")
    print(
        f"Rollback helper {report.rollback[:12]}, receipt format {report.receipt_format}"
    )
    for path in report.paths:
        print(" ", path)
    print("Offline packaging passed for local mail, client mail and verification.")


def main(action: Action, client_test: bool = False) -> None:
    if action not in ("deploy", "verify", "rollback") or (
        action != "deploy" and client_test
    ):
        raise RuntimeError("Invalid deployment action")
    if not sys.stdin.isatty() or os.getuid() == 0:
        raise RuntimeError("Use your normal workstation terminal as bluew")
    token = secrets.token_hex(16)
    undo = action == "rollback"
    if undo:
        command = (
            "sudo -- /usr/bin/python3 -IBu /var/lib/r14s-deploy/transaction.py rollback"
        )
    else:
        command = build(prepare(), token, client_test, verify_only=action == "verify")
        if action == "verify":
            print(
                "Checking the installed release. One local message and cleanup.",
                flush=True,
            )
        elif client_test:
            print("Keep your mail client ready. Wait for the test subject.", flush=True)
        else:
            print("Automatic local mail test and cleanup on update.", flush=True)
        transport.preflight()
    transport.launch(command, token, undo)
