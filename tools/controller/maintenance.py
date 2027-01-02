"""Build the maintenance package from pinned Git revisions."""

import ast
import base64
import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import zlib
from typing import Generic, Literal, TypedDict, TypeVar

from tools import catalog
from tools.controller import deploy, observe, release, transport

DEFINITION = "releases/maintenance.json"
PHASE9E = "eee6eee936164ee4da3d88ecdfd6b882eecfcdaf"
UNITS = "/etc/systemd/system/"
LIB = "/usr/local/lib/"
RETIRED = {
    UNITS + "bluew-disk-check.timer",
    UNITS + "bluew-disk-check.service",
    UNITS + "bluew-disk-check.service.d/60-r14s.conf",
    UNITS + "bluew-disk-check.service.d/90-unprivileged.conf",
    UNITS + "r14s-health.service.d/70-checksums.conf",
    "/usr/local/bin/bluew-disk-alert.sh",
    LIB + "r14s-checksums.py",
}
UPDATED = {
    "/etc/rsnapshot.conf",
    UNITS + "r14s-health.service",
    UNITS + "r14s-kernel-check.service",
    UNITS + "r14s-monitor-host.service",
    LIB + "r14s-health.py",
    LIB + "r14s-monitor/check.py",
    LIB + "r14s-7b.py",
    LIB + "r14s-7b-baseline.json",
}


SCRIPTS = {
    LIB + "r14s-7b-baseline.json",
    LIB + "r14s-7b-network.py",
    LIB + "r14s-7b-repository.py",
    LIB + "r14s-7b.py",
    LIB + "r14s-health.py",
    LIB + "r14s-mailreports.py",
    LIB + "r14s-monitor/check.py",
}


class MaintenanceDefinition(TypedDict):
    base: str
    revision: str
    rollout: str
    history: str


Row = TypeVar("Row")


class Payload(TypedDict, Generic[Row]):
    files: dict[str, Row]
    base: str
    revision: str
    host: Literal["r14s-lab", "trashbox"]
    engine: str
    history: str
    tx: str
    live: str
    mail: str


FileChange = tuple[int, str, str | None]
MaintenancePackage = Payload[FileChange]
WirePackage = Payload[list[int | str | None]]


def changes(old: catalog.Catalog, new: catalog.Catalog) -> None:
    changed = {p for p in old.keys() & new.keys() if old[p] != new[p]}
    if (
        changed != UPDATED
        or old.keys() - new.keys() != RETIRED
        or new.keys() - old.keys()
        or any(old[p].mode != new[p].mode for p in UPDATED)
    ):
        raise ValueError("Expected only the monitoring and snapshot changes")


def script_changes(old: catalog.Catalog, new: catalog.Catalog) -> None:
    if (
        old.keys() != new.keys()
        or {p for p in old if old[p] != new[p]} != SCRIPTS
        or any(old[p].mode != new[p].mode for p in SCRIPTS)
    ):
        raise ValueError("Expected only the six monitoring scripts and their manifest")


def enabled() -> bool:
    return bool(observe.git("ls-tree", "HEAD", "--", DEFINITION))


def definition(ref: str = "HEAD") -> MaintenanceDefinition:
    pin = json.loads(
        observe.git("show", ref + ":" + DEFINITION),
        object_pairs_hook=release.unique_fields,
    )
    if (
        not isinstance(pin, dict)
        or pin.keys() != MaintenanceDefinition.__required_keys__
        or not all(isinstance(v, str) for v in pin.values())
        or not all(re.fullmatch("[0-9a-f]{64}", pin[k]) for k in ("rollout", "history"))
        or not all(re.fullmatch("[0-9a-f]{40}", pin[k]) for k in ("base", "revision"))
        or any(observe.revision(pin[k]) != pin[k] for k in ("base", "revision"))
    ):
        raise ValueError("Invalid maintenance definition")
    return MaintenanceDefinition(
        base=pin["base"],
        revision=pin["revision"],
        rollout=pin["rollout"],
        history=pin["history"],
    )


def package(target: str, *, lab: bool = False) -> MaintenancePackage:
    pin = definition(target)
    report = observe.reporting(target)
    base, revision = pin["base"], pin["revision"]
    historical = base == report.approved and revision == PHASE9E
    if not historical and base != PHASE9E:
        raise ValueError("Expected the confirmed Phase 9E release")
    helpers = deploy.helpers(target, report)
    old, new = observe.read_tree(base), observe.read_tree(revision)
    if observe.read_tree(target) != new:
        raise ValueError("Managed files differ from the maintenance release")
    if historical:
        changes(old, new)
        updated, retired = UPDATED, RETIRED
    else:
        script_changes(old, new)
        updated, retired = SCRIPTS, set()
    sources = {}
    for name in ("rollout", "history"):
        raw = observe.git("show", f"{target}:tools/deployment/{name}.py")
        if hashlib.sha256(raw).hexdigest() != pin[name]:
            raise ValueError("Unreviewed deployment helper " + name)
        ast.parse(raw, feature_version=(3, 11))
        sources[name] = raw.decode()
    files: dict[str, FileChange] = {}
    for path in sorted(updated | retired):
        before = observe.git("show", base + ":files" + path).decode()
        after = None
        if path in updated:
            after = observe.git("show", revision + ":files" + path).decode()
            if path.endswith(".py"):
                ast.parse(after, feature_version=(3, 11))
        files[path] = (int(old[path].mode, 8), before, after)
    return MaintenancePackage(
        files=files,
        base=base,
        revision=revision,
        host="r14s-lab" if lab else "trashbox",
        engine=sources["rollout"],
        history=sources["history"],
        tx=observe.git("show", target + ":tools/controller/transaction.py").decode(),
        live=helpers["live.py"],
        mail=helpers["localmail.py"],
    )


def prepare() -> MaintenancePackage:
    if observe.git("status", "--porcelain"):
        raise RuntimeError("Expected a clean checkout")
    return package(observe.revision("HEAD"))


def wire_package(data: MaintenancePackage) -> WirePackage:
    return {**data, "files": {path: list(row) for path, row in data["files"].items()}}


def build(data: MaintenancePackage, token: str, verify_only: bool = False) -> str:
    raw = json.dumps(wire_package(data)).encode()
    packed = base64.b64encode(zlib.compress(raw, 9)).decode()
    program = f"""import base64,json,zlib
data=json.loads(zlib.decompress(base64.b64decode({packed!r})))
exec(compile(data['engine'],'rollout.py','exec'))
try:
    production(data,{token!r},{verify_only!r})
except RuntimeError as exc:
    raise SystemExit(str(exc)) from None
except Exception as exc:
    raise SystemExit('Deployment stopped: '+type(exc).__name__) from None
"""
    command = shlex.join(["sudo", "--", "/usr/bin/python3", "-IBu", "-c", program])
    if len(command.encode()) > 120000:
        raise RuntimeError("Deployment exceeds SSH command size limit")
    return command


def check() -> None:
    data = prepare()
    for verify in (False, True):
        build(data, "0" * 32, verify)
    print(
        f"Maintenance {data['base'][:12]} to {data['revision'][:12]}. Verified {len(data['files'])} paths and deployment helpers."
    )


def check_timer() -> None:
    source = """import socket,subprocess
if socket.gethostname() != "trashbox":
    raise SystemExit(1)
active = subprocess.check_output([
    "/usr/bin/systemctl","list-units","--no-legend","--plain","--no-pager",
    "--state=active,activating","r14s-9e-*.timer","r14s-scripts-*.timer"
],timeout=10)
if active.strip():
    raise SystemExit(1)
"""
    result = subprocess.run(
        transport.session(source),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
    )
    if result.returncode:
        raise RuntimeError(
            "Remote command finished. Could not verify timer shutdown over SSH."
        )
    print("Confirmed over fresh SSH that no maintenance rollback timer remains active.")


def main(action: deploy.Action, client_test: bool) -> None:
    if client_test:
        raise ValueError("The maintenance release uses the automatic alias test")
    if not sys.stdin.isatty() or os.getuid() == 0:
        raise RuntimeError("Run as bluew on sandkasten")
    token = secrets.token_hex(16)
    if action == "rollback":
        transport.launch(
            "sudo -- /usr/bin/python3 -IB /var/lib/r14s-deploy/scripts.py rollback",
            token,
            True,
        )
        check_timer()
        return
    if action not in ("verify", "deploy"):
        raise ValueError("Unknown maintenance action")
    command = build(prepare(), token, action == "verify")
    transport.preflight()
    print("One local alias delivery and cleanup. Keep this terminal open.", flush=True)
    transport.launch(command, token, False)
    check_timer()
