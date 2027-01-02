"""Require typed public signatures, including stubs for release-pinned helpers."""

import ast
import sys
from collections import Counter
from collections.abc import Iterator
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import python_sources

Function = ast.FunctionDef | ast.AsyncFunctionDef


def public(tree: ast.AST, owner: str = "") -> Iterator[tuple[str, Function]]:
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.ClassDef):
            if not node.name.startswith("_"):
                yield from public(node, owner + node.name + ".")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_") or (
                owner and node.name.startswith("__") and node.name.endswith("__")
            ):
                yield owner + node.name, node
        else:
            yield from public(node, owner)


def missing(tree: ast.AST) -> Iterator[tuple[int, str, str]]:
    for name, node in public(tree):
        args = node.args
        positional = args.posonlyargs + args.args
        static = any(
            isinstance(d, ast.Name) and d.id == "staticmethod"
            for d in node.decorator_list
        )
        if (
            "." in name
            and not static
            and positional
            and positional[0].arg in {"self", "cls"}
        ):
            positional = positional[1:]
        for arg in positional + args.kwonlyargs:
            if arg.annotation is None:
                yield arg.lineno, name, arg.arg
        for prefix, var in (("*", args.vararg), ("**", args.kwarg)):
            if var and var.annotation is None:
                yield var.lineno, name, prefix + var.arg
        if node.returns is None:
            yield node.lineno, name, "return"


def signatures(tree: ast.AST) -> Counter[str]:
    result: Counter[str] = Counter()
    for name, node in public(tree):
        args = deepcopy(node.args)
        for arg in ast.walk(args):
            if isinstance(arg, ast.arg):
                arg.annotation = None
        args.defaults = [ast.Constant(Ellipsis) for _ in args.defaults]
        args.kw_defaults = [
            ast.Constant(Ellipsis) if default is not None else None
            for default in args.kw_defaults
        ]
        decorators = "".join(f"@{ast.unparse(d)} " for d in node.decorator_list)
        prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
        result[f"{decorators}{prefix}{name}({ast.unparse(args)})"] += 1
    return result


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_bytes(), filename=str(path))


def main(paths: list[Path]) -> int:
    sources = set(paths)
    failed = False
    for path in paths:
        if path.parent == Path("tests") and path.match("test_*.py"):
            continue
        tree = parse(path)
        stub = path.with_suffix(".pyi")
        if path.suffix == ".py" and stub in sources:
            actual = signatures(tree)
            declared = signatures(parse(stub))
            for signature in (actual - declared) + (declared - actual):
                print(
                    f"{path}: signature differs from {stub}: {signature}",
                    file=sys.stderr,
                )
                failed = True
            continue
        for line, name, slot in missing(tree):
            print(
                f"{path}:{line}: {name}: missing annotation for {slot}", file=sys.stderr
            )
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(python_sources.inputs(sys.argv[1:])))
