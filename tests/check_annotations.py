"""Require annotations for public parameters and returns added since the migration."""

import ast
import os
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import python_sources

BASE = "94748bde4f8f8767f5c0be46f730ac88a0e9eca8"


def missing(tree: ast.AST, owner: str = "") -> Iterator[tuple[int, str, str]]:
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.ClassDef):
            if not node.name.startswith("_"):
                yield from missing(node, owner + node.name + ".")
            continue
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from missing(node, owner)
            continue
        if node.name.startswith("_") and not (
            owner and node.name.startswith("__") and node.name.endswith("__")
        ):
            continue
        name = owner + node.name
        args = node.args
        positional = args.posonlyargs + args.args
        static = any(
            isinstance(d, ast.Name) and d.id == "staticmethod"
            for d in node.decorator_list
        )
        if owner and not static and positional and positional[0].arg in {"self", "cls"}:
            positional = positional[1:]
        for arg in positional + args.kwonlyargs:
            if arg.annotation is None:
                yield arg.lineno, name, arg.arg
        for prefix, var in (("*", args.vararg), ("**", args.kwarg)):
            if var and var.annotation is None:
                yield var.lineno, name, prefix + var.arg
        if node.returns is None:
            yield node.lineno, name, "return"


def git(*args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
    )


def main(paths: list[Path]) -> int:
    try:
        tracked = set(git("ls-tree", "-rz", "--name-only", BASE).split(b"\0"))
    except subprocess.CalledProcessError:
        sys.exit(f"Missing annotation history. Use a full checkout containing {BASE}.")
    failed = False
    for path in paths:
        if path.parent == Path("tests") and path.match("test_*.py"):
            continue
        gaps = list(missing(ast.parse(path.read_bytes(), filename=str(path))))
        if not gaps:
            continue
        old: Counter[tuple[str, str]] = Counter()
        if os.fsencode(path) in tracked:
            original = git("cat-file", "blob", f"{BASE}:{path}")
            if python_sources.is_python(path, original[:512]):
                old.update(
                    (name, slot) for _, name, slot in missing(ast.parse(original))
                )
        for line, name, slot in gaps:
            if old[name, slot]:
                old[name, slot] -= 1
            else:
                print(
                    f"{path}:{line}: {name}: missing annotation for {slot}",
                    file=sys.stderr,
                )
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(python_sources.inputs(sys.argv[1:])))
