"""Check managed Python without changing the approved release."""

import hashlib
import json
import subprocess
import sys
from functools import cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import catalog


@cache
def source_digest(path: str) -> str:
    source = Path(path).read_bytes()
    if path == "files" + catalog.WORKER:
        source = catalog.with_manifest_digest(source, "0" * 64)
    return hashlib.sha256(source).hexdigest()


def main() -> int:
    known = json.loads(Path("tests/managed-diagnostics.json").read_bytes())
    reviewed = []
    failed = False
    for tool, options in (("ruff", []), ("ty", ["--python-version", "3.11"])):
        result = subprocess.run(
            [
                f".venv/bin/{tool}",
                "check",
                "files",
                "--output-format",
                "gitlab",
                *options,
            ],
            stdout=subprocess.PIPE,
            check=False,
        )
        if result.returncode not in (0, 1):
            return result.returncode
        findings = json.loads(result.stdout)
        if result.returncode and not findings:
            sys.exit(f"{tool} failed without diagnostics")
        for item in findings:
            location = item["location"]
            path = location["path"]
            start = location["positions"]["begin"]
            where = f"{start['line']}:{start['column']}"
            key = f"{tool} {where} {item['check_name']}"
            match = known.get(path)
            if (
                match
                and key in match["diagnostics"]
                and source_digest(path) == match["sha256"]
            ):
                match["diagnostics"].remove(key)
                reviewed.append(f"Known {path}:{where}: {item['description']}")
            else:
                print(f"{path}:{where}: {item['description']}", file=sys.stderr)
                failed = True
    if not failed:
        print(*reviewed, sep="\n")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
