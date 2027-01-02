"""Restore a stopped Debian 12 guest from its local console."""

import grp
import os
import platform
import pwd
import re
import runpy
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from catalog import FILES, digest, require, reviewed

TARGETS = {
    "r14s-lab": (Path("/etc/r14s-recovery-lab"), "disposable offline guest"),
    "r14s-rebuild": (Path("/etc/r14s-rebuild"), "offline replacement"),
}
EXTRACTS = Path("/srv/r14s-recovery")
BOX = "/home/bluew/Mail"
LE = "/etc/letsencrypt"
NAMES = ("mail.r14s.ch", "r14s.ch", "mta-sts.r14s.ch")
DKIM = "/etc/postfix/dkim"
ALIASES_SHA = "cdd9549f696da5e230112e99c44798e0acf9139c7f8ba095f4f5e75230fba4da"
SIEVE = "/var/lib/dovecot/sieve/default.sieve"
BINARY = "/var/lib/dovecot/sieve/default.svbin"
PRIVATE_FILES = {
    "/etc/aliases": ALIASES_SHA,
    "/etc/apt/apt.conf.d/52unattended-upgrades-local": "73412617c2aef4febe76aafadfbffe43c2647909504e35a2765dd35520b39fee",
    SIEVE: "e598b3002af5843f2dcb10ad86ae825f270b31e8efb60b8f7992ea10b40d703b",
}
SITES = ("default", "mail", "r14s")
ROOT = Path("/")


def command(*args: str | Path) -> bytes:
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=30
    ).stdout


def guard() -> None:
    require(os.geteuid() == 0, "Requires the offline guest console as root")
    hostname = socket.gethostname()
    require(hostname in TARGETS, "Wrong host")
    require(os.listdir("/sys/class/net") == ["lo"], "Remove all virtual NICs")
    marker, text = TARGETS[hostname]
    require(
        platform.freedesktop_os_release().get("VERSION_ID") == "12"
        and platform.freedesktop_os_release()["ID"] == "debian"
        and platform.machine() == "x86_64",
        "Expected Debian 12 amd64",
    )
    require(
        marker.resolve() == marker
        and marker.is_file()
        and marker.stat().st_uid == 0
        and stat.S_IMODE(marker.stat().st_mode) == 0o600
        and marker.read_text() == text + "\n",
        "Missing offline recovery marker",
    )
    require(
        command("systemd-detect-virt", "--vm").strip() in (b"kvm", b"qemu"),
        "Expected QEMU guest",
    )
    for path in ("/etc/.git", "/var/lib/r14s-monitor", "/var/lib/r14s-backup"):
        require(not os.path.lexists(path), "Unexpected production state")
    active = command(
        "systemctl",
        "list-units",
        "--state=active,activating,reloading",
        "--plain",
        "--no-pager",
        "--no-legend",
        "ssh*.service",
        "ssh.socket",
        "postfix*",
        "dovecot*",
        "nginx*",
        "opendkim*",
        "spamd*",
        "r14s-*",
        "bluew-*",
        "rsnapshot*",
        "firewalld*",
        "fail2ban*",
    )
    require(not active.strip(), "The guest has active network or scheduled services")
    reviewed()


def path_at(root: Path, name: str) -> Path:
    require(
        name.startswith("/")
        and str(Path(name)) == name
        and ".." not in Path(name).parts
        and not name.startswith("//"),
        "Invalid path",
    )
    path = root / name[1:]
    require(path.resolve() == path, "Symlink in recovery path")
    return path


@dataclass(frozen=True)
class Entry:
    source: Path | None
    mode: int
    uid: int
    gid: int
    sha: str | None
    mtime: int | None = None


class Plan:
    def __init__(self, lab: bool = False) -> None:
        self.lab = lab
        self.entries: dict[str, Entry] = {}

    def add(
        self,
        name: str,
        source: Path | None,
        mode: int,
        owner: str = "root",
        group: str = "root",
        pin: str | None = None,
        dated: bool = False,
    ) -> None:
        require(name not in self.entries, "Duplicate target")
        uid = pwd.getpwnam(owner).pw_uid if self.lab else os.getuid()
        gid = grp.getgrnam(group).gr_gid if self.lab else os.getgid()
        sha = mtime = None
        if source is not None:
            require(
                source.resolve() == source and source.is_file(),
                "Missing or unsafe source",
            )
            sha = digest(source)
            if pin:
                require(sha == pin, "Source checksum mismatch")
            if dated:
                mtime = source.stat().st_mtime_ns
        self.entries[name] = Entry(source, mode, uid, gid, sha, mtime)

    def public(self) -> None:
        for name, meta in reviewed()[0].items():
            self.add(name, FILES / name[1:], int(meta.mode, 8), pin=meta.sha256)

    def tree(self, source: Path, name: str, mailbox: bool = False) -> None:
        base = path_at(source, name)
        require(base.is_dir(), "Missing snapshot directory")
        owner = "bluew" if mailbox else "root"
        for item in [base, *sorted(base.rglob("*"))]:
            require(not item.is_symlink(), "Unexpected link in snapshot tree")
            target = "/" + str(item.relative_to(source))
            if item.is_dir():
                self.add(target, None, 0o700 if mailbox else 0o755, owner, owner)
            else:
                self.add(
                    target,
                    item,
                    0o600 if mailbox else 0o644,
                    owner,
                    owner,
                    dated=mailbox,
                )

    def snapshots(self, full: Path, mail: Path, pins: Mapping[str, str]) -> None:
        require(full != mail, "Use separate extracts")
        for name, pin in pins.items():
            origin = mail if name.startswith("/var/lib/dovecot/") else full
            self.add(name, path_at(origin, name), 0o644, pin=pin)
        for name in ("keytable", "signingtable", "trustedhosts"):
            target = f"{DKIM}/{name}"
            self.add(target, path_at(full, target), 0o644)
        table = path_at(full, DKIM + "/keytable").read_text()
        keys = re.findall(r"(?m)^\s*[^#\s]+\s+r14s\.ch:mail:(\S+)\s*$", table)
        require(
            len(keys) == 1 and Path(keys[0]).parent == Path(DKIM + "/r14s.ch"),
            "Unexpected signing key target",
        )
        self.add(keys[0], path_at(full, keys[0]), 0o640, group="opendkim")
        for file in ("options-ssl-nginx.conf", "ssl-dhparams.pem"):
            self.add(f"{LE}/{file}", path_at(full, f"{LE}/{file}"), 0o644)
        for host in NAMES:
            live = f"{LE}/live/{host}"
            self.add(live, None, 0o700)
            for kind in ("privkey", "fullchain"):
                name = f"{live}/{kind}.pem"
                link = path_at(full, live) / (kind + ".pem")
                target = os.readlink(link)
                require(
                    re.fullmatch(
                        rf"\.\./\.\./archive/{re.escape(host)}/{kind}\d+\.pem", target
                    ),
                    "Unexpected Certbot link",
                )
                src = path_at(full, f"{LE}/archive/{host}/{Path(target).name}")
                self.add(name, src, 0o600 if kind == "privkey" else 0o644)
        self.tree(full, "/var/www")
        for name in ("r14s", "r14s-mta-sts"):
            require(f"/var/www/{name}" in self.entries, "Missing web root")
        spool = path_at(mail, "/var/mail")
        require(
            spool.is_dir()
            and all(
                not p.is_symlink() and p.is_file() and p.stat().st_size == 0
                for p in spool.iterdir()
            ),
            "Unexpected spool data",
        )
        for home in path_at(mail, "/home").iterdir():
            require(
                not home.is_symlink()
                and (home.name == "bluew" or not (home / "Mail").exists()),
                "Another mailbox requires review",
            )
        for rel in (
            ".forward",
            ".dovecot.sieve",
            ".procmailrc",
            "sieve",
            ".spamassassin",
        ):
            require(
                not os.path.lexists(mail / "home/bluew" / rel),
                "Review new mailbox filters",
            )
        self.tree(mail, BOX, mailbox=True)
        folders = [
            key[:-4]
            for key in self.entries
            if key.startswith(BOX + "/") and key.endswith("/cur")
        ]
        expected = {
            BOX + "/" + name for name in ("Inbox", "Drafts", "Junk", "Sent", "Trash")
        }
        require(expected <= set(folders), "Missing audited Maildir folder")
        for folder in folders:
            for part in ("cur", "new"):
                require(
                    path_at(mail, folder + "/" + part).is_dir(), "Incomplete Maildir"
                )
            if folder in expected:
                require(
                    path_at(mail, folder + "/dovecot-uidlist").is_file(),
                    "Missing UID list",
                )
            if folder + "/tmp" not in self.entries:
                self.add(folder + "/tmp", None, 0o700, "bluew", "bluew")
        require(
            any(
                name.startswith((BOX + "/Inbox/cur/", BOX + "/Inbox/new/"))
                and entry.source
                for name, entry in self.entries.items()
            ),
            "Empty Inbox",
        )
        state = path_at(mail, "/var/lib/dovecot")
        require(state.is_dir(), "Missing Dovecot state")
        sieve = path_at(mail, "/var/lib/dovecot/sieve")
        require(sieve.is_dir(), "Missing Sieve directory")
        require(
            {f.name for f in sieve.iterdir()} <= {"default.sieve", "default.svbin"},
            "Unexpected delivery filter",
        )

    def pending(self, root: Path) -> list[tuple[Path, Entry]]:
        require(not self.lab or root == ROOT, "Wrong lab target")
        require(
            self.lab or (root != ROOT and os.geteuid() != 0),
            "Preview must be unprivileged",
        )
        changes = []
        for name, entry in self.entries.items():
            dst = path_at(root, name)
            if dst.exists():
                st = dst.lstat()
                require(
                    dst.is_dir() if entry.source is None else dst.is_file(),
                    "Incompatible target",
                )
                metadata = (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
                matches = metadata == (entry.mode, entry.uid, entry.gid)
                if entry.mtime is not None:
                    matches = matches and st.st_mtime_ns == entry.mtime
                if matches and (entry.source is None or digest(dst) == entry.sha):
                    continue
                require(
                    not name.startswith(BOX + "/") and name != BOX,
                    "Existing mailbox differs",
                )
            changes.append((dst, entry))
        box = path_at(root, BOX)
        if BOX in self.entries and box.exists():
            require(
                not any(dst.is_relative_to(box) for dst, _ in changes),
                "Refusing to merge into an existing mailbox",
            )
            require(
                all(
                    "/" + str(p.relative_to(root)) in self.entries
                    for p in box.rglob("*")
                ),
                "Destination contains additional mail",
            )
        return changes

    def apply(self, root: Path) -> int:
        changes = self.pending(root)
        for dst, entry in changes:
            dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            if entry.source is None:
                dst.mkdir(exist_ok=True, mode=entry.mode)
                if self.lab:
                    os.chown(dst, entry.uid, entry.gid)
                dst.chmod(entry.mode)
                continue
            with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as out:
                tmp = Path(out.name)
                try:
                    with entry.source.open("rb") as src:
                        shutil.copyfileobj(src, out)
                    out.flush()
                    require(digest(tmp) == entry.sha, "Source changed during restore")
                    if self.lab:
                        os.fchown(out.fileno(), entry.uid, entry.gid)
                    tmp.chmod(entry.mode)
                    if entry.mtime is not None:
                        os.utime(tmp, ns=(entry.mtime, entry.mtime))
                    tmp.replace(dst)
                finally:
                    tmp.unlink(missing_ok=True)
        require(not self.pending(root), "Post-copy verification failed")
        return len(changes)


def site_links(verify: bool = False) -> int:
    changed = 0
    base = path_at(ROOT, "/etc/nginx/sites-enabled")
    require(
        base.is_dir() and {p.name for p in base.iterdir()} <= set(SITES),
        "Unexpected nginx site",
    )
    for site in SITES:
        link = base / site
        target = Path("/etc/nginx/sites-available") / site
        if link.is_symlink() and link.resolve(strict=True) == target:
            continue
        require(not verify and not os.path.lexists(link), "Unexpected nginx link")
        link.symlink_to(target)
        changed += 1
    return changed


def maps() -> int:
    count = 0
    for name, args in (
        ("/etc/aliases", ["newaliases"]),
        ("/etc/postfix/virtual", ["postmap", "hash:/etc/postfix/virtual"]),
    ):
        db = path_at(ROOT, name + ".db")
        if not db.is_file() or db.stat().st_mtime_ns < Path(name).stat().st_mtime_ns:
            command(*args)
            count += 1
    return count + compile_sieve(0, grp.getgrnam("bluew").gr_gid)


def compile_sieve(uid: int, gid: int) -> bool:
    source = path_at(ROOT, SIEVE)
    binary = path_at(ROOT, BINARY)
    changed = (
        not binary.exists() or binary.stat().st_mtime_ns < source.stat().st_mtime_ns
    )
    if changed:
        command("sievec", str(source), str(binary))
    st = binary.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "Unsafe Sieve binary")
    if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (uid, gid, 0o640):
        os.chown(binary, uid, gid)
        binary.chmod(0o640)
        return True
    return changed


def verify_guest() -> None:
    binary = path_at(ROOT, BINARY)
    st = binary.stat()
    require(
        stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and st.st_gid == grp.getgrnam("bluew").gr_gid
        and stat.S_IMODE(st.st_mode) == 0o640,
        "Wrong Sieve binary permissions",
    )
    command("runuser", "-u", "bluew", "--", "test", "-r", str(binary))
    module = runpy.run_path("/usr/local/lib/r14s-7b.py")
    module["load_pins"]()
    require(module["alias_check"](), "Alias validation failed")
    for name in ("root", "dmarc"):
        require(
            command("postalias", "-q", name, "hash:/etc/aliases").strip() == b"bluew",
            "Alias mismatch",
        )
    for args in (
        ["visudo", "-c"],
        ["sshd", "-t"],
        ["nginx", "-t"],
        ["opendkim", "-n"],
        ["postconf", "-n"],
        ["postconf", "-M"],
        ["doveconf", "-n"],
        ["firewall-offline-cmd", "--check-config"],
    ):
        command(*args)
    effective = dict(
        line.split(" ", 1)
        for line in command("sshd", "-T").decode().splitlines()
        if " " in line
    )
    for name, value in module["EXPECTED"]["SSH"].items():
        if name != "match_blocks":
            require(effective.get(name) == value, "SSH policy mismatch")
    table = Path(DKIM + "/keytable").read_text()
    keyfile = re.findall(r"(?m)^\s*[^#\s]+\s+r14s\.ch:mail:(\S+)\s*$", table)[0]
    command(
        "runuser",
        "-u",
        "opendkim",
        "--",
        "openssl",
        "pkey",
        "-in",
        keyfile,
        "-check",
        "-noout",
    )
    for host in NAMES:
        base = Path(LE) / "live" / host
        cert = command(
            "openssl", "x509", "-in", base / "fullchain.pem", "-noout", "-pubkey"
        )
        key = command("openssl", "pkey", "-in", base / "privkey.pem", "-pubout")
        require(cert == key, "TLS key mismatch")
        command(
            "openssl", "x509", "-in", base / "fullchain.pem", "-checkend", "0", "-noout"
        )
        command(
            "openssl",
            "verify",
            "-verify_hostname",
            host,
            "-untrusted",
            base / "fullchain.pem",
            base / "fullchain.pem",
        )


def main(action: str) -> None:
    os.umask(0o022)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    if action == "preview":
        require(os.geteuid() != 0, "Do not preview as root")
        with tempfile.TemporaryDirectory() as tmp:
            plan = Plan()
            plan.public()
            count = plan.apply(Path(tmp))
            require(
                count == len(plan.entries) and not plan.apply(Path(tmp)),
                "Preview drift",
            )
            print(
                f"Staged {count} files, verified all hashes and modes. Second pass changed 0 files."
            )
        return
    guard()
    if action == "guard":
        return
    public = Plan(lab=True)
    public.public()
    changed = 0
    for account, number in (("bluew", 1000), ("dmarc", 1002)):
        user = pwd.getpwnam(account)
        require(
            (user.pw_uid, user.pw_gid, user.pw_dir)
            == (number, number, "/home/" + account)
            and command("passwd", "-S", account).split()[1] == b"L",
            "Unsafe mail account",
        )
    for name in (
        ".ssh",
        ".forward",
        ".procmailrc",
        ".dovecot.sieve",
        "sieve",
        ".spamassassin",
    ):
        require(
            not os.path.lexists(Path("/home/bluew") / name),
            "Unexpected login or mail hook",
        )
    require(
        set(grp.getgrnam("r14s-mail-login").gr_mem) == {"bluew"}, "Unexpected PAM group"
    )
    if action == "provision":
        changed = public.apply(ROOT) + site_links()
    else:
        require(not public.pending(ROOT), "Provisioning incomplete")
        site_links(verify=True)
        require(
            EXTRACTS.resolve() == EXTRACTS
            and EXTRACTS.stat().st_uid == 0
            and EXTRACTS.stat().st_mode & 0o077 == 0,
            "Unsafe recovery mount",
        )
        full, mail = EXTRACTS / "full", EXTRACTS / "mail"
        for folder in (full, mail):
            require(
                os.statvfs(folder).f_flag & os.ST_RDONLY, "Extract must be read-only"
            )
        private = Plan(lab=True)
        private.snapshots(full, mail, {**reviewed()[1], **PRIVATE_FILES})
        if action == "restore":
            changed = private.apply(ROOT)
        else:
            require(not private.pending(ROOT), "Incomplete restore")
            if action == "maps":
                changed = maps()
            elif action == "verify":
                verify_guest()
            else:
                raise ValueError("Unknown action")
    print("updated" if changed else "unchanged")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        subprocess.SubprocessError,
    ) as exc:
        sys.exit(
            str(exc)
            if type(exc) is ValueError
            else "Recovery check failed. Inspect the isolated guest privately."
        )
