"""Package the reviewed reporting change. Keep the rollback path independent of Git."""

import ast
import base64
import json
import os
import secrets
import shlex
import sys
import zlib

from tools import observe, transaction, transport


def build(token, client_test=False):
    current = observe.revision("HEAD")
    if observe.git("status", "--porcelain") or observe.read_tree(
        current
    ) != observe.read_tree(observe.RELEASE):
        raise RuntimeError("Expected a clean checkout with the reviewed report")
    old, new = observe.read_tree(observe.AUDITED), observe.read_tree(observe.RELEASE)
    if {p for p in old.keys() | new.keys() if old.get(p) != new.get(p)} != set(
        transaction.FILES
    ):
        raise RuntimeError("Unexpected production file list")

    def source(name):
        code = observe.git("show", current + ":tools/" + name + ".py").decode()
        ast.parse(code, feature_version=(3, 11))
        return code

    def image(rev):
        return {
            p: observe.git("show", rev + ":files" + p).decode()
            for p in transaction.FILES
        }

    data = dict(
        engine=source("transaction"),
        mail=source("aliascheck" if client_test else "localmail"),
        client_test=client_test,
        server=source("live"),
        before=image(observe.AUDITED),
        after=image(observe.RELEASE),
        revision=observe.RELEASE,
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


def main(undo, client_test=False):
    if not sys.stdin.isatty() or os.getuid() == 0:
        raise RuntimeError("Use your normal workstation terminal as bluew")
    token = secrets.token_hex(16)
    if undo:
        command = (
            "sudo -- /usr/bin/python3 -IBu /var/lib/r14s-deploy/transaction.py rollback"
        )
    else:
        command = build(token, client_test)
        if client_test:
            print("Keep your mail client ready. Wait for the test subject.", flush=True)
        else:
            print("Automatic local mail test and cleanup on update.", flush=True)
        transport.preflight()
    transport.launch(command, token, undo)
