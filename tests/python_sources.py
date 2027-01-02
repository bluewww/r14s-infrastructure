"""Discover Python in the working tree without importing it."""

import os
import re
import subprocess
import sys
from pathlib import Path

SHEBANG = re.compile(
    rb"^#![ \t]*(?:\S*/)?"
    rb"(?:env[ \t]+(?:(?:-\S+|\w+=\S*)[ \t]+)*(?:-S|--split-string=)?(?:\S*/)?)?"
    rb"(?:python|pypy)(?:\d+(?:\.\d+)*t?)?(?:\s|$)"
)


def is_python(path: Path, first_line: bytes) -> bool:
    return path.suffix in {".py", ".pyi"} or bool(SHEBANG.match(first_line))


def paths() -> list[Path]:
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    )
    sources = []
    for name in sorted(set(os.fsdecode(files).split("\0")) - {""}):
        path = Path(name)
        if any(parent.is_symlink() for parent in reversed(path.parents)):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            if is_python(path, stream.readline(512)):
                sources.append(path)
    return sources


def inputs(args: list[str]) -> list[Path]:
    return [Path(arg) for arg in args] if args else paths()


if __name__ == "__main__":
    for path in paths():
        sys.stdout.buffer.write(os.fsencode(path) + b"\0")
