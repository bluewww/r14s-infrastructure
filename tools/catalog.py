"""Check the public tree against the reviewed service baseline."""
import hashlib
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "files"
BASE = "/usr/local/lib/r14s-7b-baseline.json"
BASE_SHA = "c935939bb02245845de0fcf135e3cef65ff9b60e8e6c4f2aa73dcfed67afac33"
PRIVATE = {"/etc/postfix/virtual", "/etc/postfix/login_maps.pcre"}
EXECUTABLE = {
    "/usr/local/sbin/r14s-backup": "0700",
    "/usr/local/bin/bluew-disk-alert.sh": "0755",
    "/etc/letsencrypt/renewal-hooks/deploy/r14s-mta-sts": "0755",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def inventory():
    entries = {}
    for file in sorted(FILES.rglob("*")):
        mode = file.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "Unexpected link or special file")
        key = "/" + file.relative_to(FILES).as_posix()
        require(key not in PRIVATE, "Private file under files/")
        entries[key] = {"mode": EXECUTABLE.get(key, "0644"), "sha256": digest(file)}
    require(entries[BASE]["sha256"] == BASE_SHA, "Unknown Phase 7B baseline")
    pins = json.loads((FILES / BASE[1:]).read_text())
    require(len(pins) == 48 and PRIVATE <= pins.keys(), "Incomplete baseline")
    for name in pins.keys() - PRIVATE:
        require(entries.get(name, {}).get("sha256") == pins[name], f"Drift at {name}")
    return entries, {name: pins[name] for name in PRIVATE}


def reviewed():
    entries, private = inventory()
    require(entries == json.loads((ROOT / "catalog.json").read_text()), "Catalog drift")
    return entries, private


if __name__ == "__main__":
    catalog, confidential = reviewed()
    print(f"{len(catalog)} reviewed files. {len(confidential)} maps deferred to restore.")
