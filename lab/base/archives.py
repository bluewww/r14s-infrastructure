"""Read the guest's package choices. Only fetch paths bound to signed SHA256 values."""

import hashlib
import lzma
import os
import re
import subprocess
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen

os.umask(0o077)
if Path.cwd() != Path.home() / ".local/share/r14s-lab":
    raise SystemExit("Run lab/base/build from the recovery checkout.")
requested = {}
for line in (
    Path("logs/resolve.log")
    .read_bytes()
    .replace(b"\r", b"")
    .decode(errors="replace")
    .splitlines()
):
    if line.startswith("'file:/opt/mirror/"):
        uri, fn, size = line.split()[:3]
        rel = urllib.parse.unquote(uri[1:-1].removeprefix("file:/opt/mirror/"))
        if (
            not re.fullmatch(r"debian(?:-security)?/pool/[a-zA-Z0-9+./_~-]+\.deb", rel)
            or ".." in Path(rel).parts
        ):
            raise ValueError(rel)
        if not re.fullmatch(r"[a-zA-Z0-9+.%_~-]+\.deb", fn):
            raise ValueError(fn)
        requested[rel] = (fn, int(size))
if not requested:
    raise ValueError(f"Only {len(requested)} packages selected")
pins = {}
for site, release in (("debian", "bookworm"), ("debian-security", "bookworm-security")):
    base = Path("apt") / site / "dists" / release
    sig = base / "InRelease"
    subprocess.run(
        [
            "gpgv",
            "--homedir",
            Path.cwd() / "gpg",
            "--keyring",
            Path.cwd() / "media/debkeys/archive.gpg",
            sig,
        ],
        check=True,
    )
    index = base / "main/binary-amd64/Packages.xz"
    expected = re.search(
        r"^ ([0-9a-f]{64}) +[0-9]+ main/binary-amd64/Packages.xz$",
        sig.read_text(),
        re.MULTILINE,
    )
    if expected is None:
        raise ValueError(f"Missing Packages.xz digest in {sig}")
    if hashlib.sha256(index.read_bytes()).hexdigest() != expected[1]:
        raise ValueError(f"Index digest mismatch for {site}")
    for chunk in lzma.decompress(index.read_bytes()).split(b"\n\n"):
        f = re.search(rb"^Filename: (.*)$", chunk, re.MULTILINE)
        if f and (rel := site + "/" + f[1].decode()) in requested:
            digest = re.search(rb"^SHA256: ([a-f0-9]{64})$", chunk, re.MULTILINE)
            if digest is None:
                raise ValueError(f"Missing SHA256 for {rel}")
            pins[rel] = digest[1].decode()
if requested.keys() != pins.keys():
    raise ValueError("Unsigned selections", requested.keys() - pins.keys())
print(
    f"Signed selections: {len(pins)}. Total bytes {sum(x[1] for x in requested.values())}.",
    flush=True,
)


def fetch(rel: str) -> None:
    path = Path("pool") / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == pins[rel]:
        return
    for n in range(4):
        try:
            with urlopen("https://deb.debian.org/" + rel, timeout=50) as response:
                data = response.read(requested[rel][1] + 1)
            if hashlib.sha256(data).hexdigest() != pins[rel]:
                raise ValueError("Hash mismatch for " + rel)
            tmp = path.with_suffix(".part")
            tmp.write_bytes(data)
            tmp.replace(path)
            return
        except OSError:
            if n == 3:
                raise
            time.sleep(2 + n)


with ThreadPoolExecutor(6) as pool:
    for i, _ in enumerate(pool.map(fetch, pins), 1):
        if i % 50 == 0:
            print(f"{i} archives ready", flush=True)
Path("kit/debs").write_text(
    "".join(f"{pins[rel]} {rel} {requested[rel][0]}\n" for rel in sorted(pins))
)
print(f"Verified {len(pins)} archives")
