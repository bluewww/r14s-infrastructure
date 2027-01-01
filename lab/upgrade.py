"""Prepare a reporting update for the disposable guest from committed files."""

import hashlib
from dataclasses import replace

from tools import transaction
from tools import catalog, observe

HEALTH = "/usr/local/lib/r14s-health.py"


def plan(base, target):
    old = observe.read_tree(base)
    new = observe.read_tree(target)
    changed = {p for p in old.keys() | new.keys() if old.get(p) != new.get(p)}
    if changed and changed != set(transaction.FILES):
        raise ValueError(
            "Only the health report and its two generated files can change"
        )

    original = observe.git("show", base + ":files" + catalog.WORKER)
    report = observe.git("show", target + ":files" + HEALTH)
    compile(report, HEALTH, "exec")
    if not changed:
        print(
            "Same managed files. Trying a temporary report change in the VM.",
            flush=True,
        )
        report += b"\nLAB_REHEARSAL = True\n"
        new[HEALTH] = replace(new[HEALTH], sha256=hashlib.sha256(report).hexdigest())
    rendered = catalog.render(new, original)
    if changed and rendered[catalog.ROOT / "catalog.json"] != catalog.encoded(
        catalog.as_dict(new)
    ):
        raise ValueError("The checker changed outside its generated digest")
    files = {HEALTH: report}
    for name in (catalog.BASE, catalog.WORKER):
        files[name] = rendered[catalog.FILES / name[1:]]
    return files
