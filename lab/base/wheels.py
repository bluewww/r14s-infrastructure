"""Fetch just the pinned, hashed wheels for CPython 3.13 on Debian 12."""

import hashlib
import json
import platform
import sys
import urllib.request
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename

if sys.version_info[:2] != (3, 13):
    raise SystemExit("Run this script with Python 3.13.")
if Path.cwd() != Path.home() / ".local/share/r14s-lab":
    raise SystemExit("Run lab/base/build from the recovery checkout.")
platforms = [f"manylinux_2_{v}_x86_64" for v in range(36, 16, -1)] + [
    "manylinux2014_x86_64"
]
tags = list(cpython_tags((3, 13), abis=["cp313"], platforms=platforms)) + list(
    compatible_tags((3, 13), interpreter="cp313", platforms=platforms)
)
dest = Path("kit/wheels")
dest.mkdir(parents=True, exist_ok=True)
records = []
for req in Path(sys.argv[1]).read_text().splitlines():
    name, version = req.split("==")
    with urllib.request.urlopen(
        f"https://pypi.org/pypi/{name}/{version}/json", timeout=25
    ) as response:
        rows = json.load(response)["urls"]
    candidates = []
    for row in rows:
        fn = row["filename"]
        if (
            not row["yanked"]
            and fn.endswith(".whl")
            and Path(fn).name == fn
            and platform.python_version() in SpecifierSet(row["requires_python"] or "")
        ):
            match = [tags.index(t) for t in parse_wheel_filename(fn)[3] if t in tags]
            if match:
                candidates.append((min(match), fn, row))
    _, fn, row = min(candidates)
    sha = row["digests"]["sha256"]
    target = dest / fn
    if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != sha:
        if not row["url"].startswith("https://files.pythonhosted.org/"):
            raise ValueError(fn)
        with urllib.request.urlopen(row["url"], timeout=45) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError(fn)
        target.write_bytes(data)
    print("Verified", fn, flush=True)
    records.append(f"{req} --hash=sha256:{sha}\n")
(dest / "pinned.txt").write_text("".join(records))
