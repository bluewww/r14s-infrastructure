"""Check Python dependencies without importing the code under review."""

import ast
import sys
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import python_sources

ALLOWED = {
    "infra": ("tools.controller",),
    "tools/catalog.py": (),
    "tools/recover.py": ("catalog",),
    "tools/controller": ("tools.catalog", "tools.controller"),
    "tools/controller/transaction.py": (),
    "tools/controller/transaction.pyi": (),
    "tools/deployment": (),
    "tools/deployment/rollout.pyi": ("tools.controller.maintenance.WirePackage",),
    "lab/drill": ("lab.controller", "tools.controller"),
    "lab/compare.py": (),
    "lab/controller": ("lab.controller",),
    "lab/controller/sources.py": (
        "lab.compare",
        "tools.recover",
        "workstation.replica",
    ),
    "lab/guest": (),
    "lab/guest/changes.pyi": ("tools.controller.maintenance.WirePackage",),
    "lab/guest/monitoring.py": ("rollout", "changes"),
    "lab/guest/rehearse.py": ("candidate", "live", "localmail", "transaction"),
    "lab/base": (),
    "lab/base/negative.py": ("yaml",),
    "lab/base/wheels.py": ("packaging",),
    "workstation": (),
    "workstation/recovery.py": ("replica",),
}


def violations(path: Path, source: str | bytes) -> Iterator[str]:
    allowed = ALLOWED.get(str(path), ALLOWED.get(str(path.parent)))
    if allowed is None:
        yield f"{path}: no import policy for this location"
        return
    for node in ast.walk(ast.parse(source, filename=str(path))):
        if isinstance(node, ast.Import):
            prefix = ""
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            if node.module:
                prefix += node.module + "."
        else:
            continue
        for alias in node.names:
            name = prefix + alias.name
            if name.partition(".")[0] in sys.stdlib_module_names:
                continue
            if not any(name == root or name.startswith(root + ".") for root in allowed):
                yield f"{path}:{node.lineno}: cannot import {name}"


def main(paths: list[Path]) -> int:
    errors = [
        error
        for path in paths
        if path.parts[0] in ("tools", "lab", "workstation") or str(path) in ALLOWED
        for error in violations(path, path.read_bytes())
    ]
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main(python_sources.inputs(sys.argv[1:])))
