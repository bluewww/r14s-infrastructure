"""Build the maintenance package from the approved reporting tree and pinned candidate."""

import ast
import base64
import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys
import zlib

from tools.controller import deploy, observe, release, transport

DEFINITION = "releases/maintenance.json"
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


def changes(old, new):
    changed = {p for p in old.keys() & new.keys() if old[p] != new[p]}
    if (
        changed != UPDATED
        or old.keys() - new.keys() != RETIRED
        or new.keys() - old.keys()
        or any(old[p].mode != new[p].mode for p in UPDATED)
    ):
        raise ValueError("Expected only the monitoring and snapshot changes")


def enabled():
    return bool(observe.git("ls-tree", "HEAD", "--", DEFINITION))


def definition(ref="HEAD"):
    pin = json.loads(
        observe.git("show", ref + ":" + DEFINITION),
        object_pairs_hook=release.unique_fields,
    )
    if (
        not isinstance(pin, dict)
        or set(pin) != {"base", "revision", "rollout", "history"}
        or not all(isinstance(v, str) for v in pin.values())
        or any(
            len(pin[k]) != 40 or observe.revision(pin[k]) != pin[k]
            for k in ("base", "revision")
        )
    ):
        raise ValueError("Invalid maintenance definition")
    return pin


def package(target, *, lab=False):
    pin = definition(target)
    report = observe.reporting(target)
    base, revision = pin["base"], pin["revision"]
    if base != report.approved:
        raise ValueError("Expected the current reporting release")
    helpers = deploy.helpers(target, report)
    old, new = observe.read_tree(base), observe.read_tree(revision)
    if observe.read_tree(target) != new:
        raise ValueError("Managed files differ from the maintenance release")
    changes(old, new)
    sources = {}
    for name in ("rollout", "history"):
        raw = observe.git("show", f"{target}:tools/deployment/{name}.py")
        if hashlib.sha256(raw).hexdigest() != pin[name]:
            raise ValueError("Unreviewed deployment helper " + name)
        ast.parse(raw, feature_version=(3, 11))
        sources[name] = raw.decode()
    files = {}
    for path in sorted(UPDATED | RETIRED):
        before = observe.git("show", base + ":files" + path).decode()
        after = None
        if path in UPDATED:
            after = observe.git("show", revision + ":files" + path).decode()
            if path.endswith(".py"):
                ast.parse(after, feature_version=(3, 11))
        files[path] = [int(old[path].mode, 8), before, after]
    return dict(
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


def prepare():
    if observe.git("status", "--porcelain"):
        raise RuntimeError("Expected a clean checkout")
    return package(observe.revision("HEAD"))


def build(data, token, verify_only=False):
    packed = base64.b64encode(zlib.compress(json.dumps(data).encode(), 9)).decode()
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


def check():
    data = prepare()
    for verify in (False, True):
        build(data, "0" * 32, verify)
    print(
        f"Maintenance {data['base'][:12]} to {data['revision'][:12]}. Verified {len(data['files'])} paths and deployment helpers."
    )


def check_timer():
    source = """import socket,subprocess
if socket.gethostname() != "trashbox":
    raise SystemExit(1)
active = subprocess.check_output([
    "/usr/bin/systemctl","list-units","--no-legend","--plain","--no-pager",
    "--state=active,activating","r14s-9e-*.timer"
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
    print("Confirmed over fresh SSH that no Phase 9E rollback timer remains active.")


def main(action, client_test):
    if client_test:
        raise ValueError("The maintenance release uses the automatic alias test")
    if not sys.stdin.isatty() or os.getuid() == 0:
        raise RuntimeError("Run as bluew on sandkasten")
    token = secrets.token_hex(16)
    if action == "rollback":
        transport.launch(
            "sudo -- /usr/bin/python3 -IB /var/lib/r14s-deploy/phase9e.py rollback",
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
