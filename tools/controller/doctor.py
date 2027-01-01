"""Report prerequisites for the offline checks without changing the checkout."""

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator

from tools import catalog
from tools.controller import observe


def environment() -> Iterator[str]:
    binaries = catalog.ROOT / ".venv/bin"
    try:
        info = subprocess.check_output(
            [
                binaries / "python",
                "-IB",
                "-c",
                "import sys, importlib.metadata as m\n"
                "print(*sys.version_info[:2], sep='.')\n"
                "for d in m.distributions(): print(d.name, d.version, sep='==')",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        yield "Create .venv with Python 3.13 and install both requirements files offline."
        return
    version, _, packages = info.partition("\n")
    if version != "3.13":
        yield "Use Python 3.13 for .venv."
    installed = set(packages.lower().splitlines())
    for name in ("requirements.txt", "requirements-dev.txt"):
        try:
            pins = (catalog.ROOT / name).read_text().splitlines()
        except OSError:
            yield f"Cannot read {name}."
            continue
        for pin in pins:
            if pin and pin.lower() not in installed:
                yield f"Install {pin} from {name} in .venv."
    for tool in ("ansible-playbook", "ruff", "ty"):
        if not shutil.which(str(binaries / tool)):
            yield f"Missing executable .venv/bin/{tool}."


def problems() -> Iterator[str]:
    if os.geteuid() == 0:
        yield "Run the checks as a regular user."
    for tool in (
        "python3",
        "shellcheck",
        "/usr/bin/git",
        "/usr/bin/gpg",
        "/usr/bin/gpgconf",
        "/usr/bin/gpg-agent",
    ):
        if not shutil.which(tool):
            yield f"Missing executable {tool}."
    try:
        observe.reporting()
    except (OSError, subprocess.SubprocessError):
        yield "Use a checkout with full local Git history and releases/reporting.json."
    except ValueError as exc:
        yield f"Check the committed releases/reporting.json. {exc}"
    yield from environment()


def main() -> int:
    errors = list(problems())
    if not shutil.which("/usr/bin/qemu-img"):
        print("SKIP  Optional disk tests require /usr/bin/qemu-img.")
    if errors:
        for message in errors:
            print(f"FAIL  {message}", file=sys.stderr)
        print("See docs/verification.md for offline setup.", file=sys.stderr)
        return 1
    print("PASS  Offline prerequisites found. Run ./infra check.")
    return 0
