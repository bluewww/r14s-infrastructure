"""Use mock credentials, an ephemeral Git repository and the real GPG binary."""

import io
import json
import os
import secrets
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workstation"))
import recovery as kit
import replica as r


class Workstation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        project = base / "git"
        project.mkdir(mode=0o700)
        (project / "docs").mkdir()
        (project / "docs/recovery.md").write_text("fixture guide")
        (project / "requirements.txt").write_text("fixture")

        def git(*args):
            subprocess.run(
                ["git", "-C", project, *args],
                env=dict(r.BASE_ENV, HOME=str(base)),
                check=True,
                capture_output=True,
            )

        self.git = git
        git("init", "-b", "main")
        git("config", "user.name", "test")
        git("config", "user.email", "test@example.invalid")
        git("add", "docs", "requirements.txt")
        git("commit", "-m", "fixture")
        self.enterContext(
            patch.multiple(
                r,
                PROJECT=project,
                DATA=base,
                LOCAL_ID=base / "local-id",
                REMOTE_ID=base / "swiss-id",
                PIN=r.sha(b"a" * 64),
                DEVICE=base / "device",
                SOURCE_PASSWORD=base / "cloud",
                PASSWORD=base / "local",
                HEARTBEATS=base,
            )
        )
        self.enterContext(patch.object(kit, "INDEX", base / "kit.json"))
        r.publish(r.LOCAL_ID, b"b" * 64)
        r.publish(r.REMOTE_ID, b"a" * 64)
        r.publish(r.PASSWORD, b"c" * 64)
        r.publish(r.SOURCE_PASSWORD, b"d" * 64)
        r.publish(
            r.DEVICE,
            json.dumps(
                {
                    "endpoint": r.ENDPOINT,
                    "access_key": "sample",
                    "secret_key": "sample",
                    "ignored": "test",
                }
            ).encode(),
        )
        for key in ["host", "backup"]:
            r.publish(
                base / (key + ".url"),
                b"https://uptime.betterstack.com/api/v1/heartbeat/"
                + secrets.token_hex(16).encode(),
            )
        home = base / "gnupg"
        home.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, GNUPGHOME=str(home)))
        self.addCleanup(
            subprocess.run,
            ["/usr/bin/gpgconf", "--homedir", home, "--kill", "gpg-agent"],
            check=False,
        )
        self.pin = home / "fixture-pin"
        self.pin.write_text(secrets.token_hex(9))
        prompt = home / "fixture-pinentry"
        prompt.write_text("""#!/bin/sh
echo OK
while read -r cmd rest; do
    case "$cmd" in
        GETPIN) echo "D $(cat "$(dirname "$0")/fixture-pin")" ;;
        BYE) exit 0 ;;
    esac
    echo OK
done
""")
        prompt.chmod(0o700)
        (home / "gpg-agent.conf").write_text(f"pinentry-program {prompt}\n")

    def save(self):
        return kit.save_kit(kit.sources())

    def test_round_trip(self):
        tag = "v2027.01.02.1"
        self.git("tag", "-a", tag, "-m", "Test release")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        path = self.save()
        self.assertEqual(kit.check_kit(), path)
        data = r.private(path)
        self.assertNotIn(b"fixture guide", data)
        raw = kit.crypt(data, decrypt=True)
        self.pin.write_text(secrets.token_hex(16))
        with self.assertRaises(r.Problem):
            kit.crypt(data, decrypt=True)
        with tarfile.open(fileobj=io.BytesIO(raw)) as arc:
            entries = {}
            for member in arc:
                stream = arc.extractfile(member)
                assert stream is not None
                entries[member.name] = stream.read()
        self.assertEqual(entries.pop("SHA256SUMS"), kit.manifest(entries))
        self.assertNotIn("ignored", json.loads(entries["swiss-device.json"]))
        bundle = r.DATA / "fixture.bundle"
        bundle.write_bytes(entries.pop("infrastructure.bundle"))
        self.assertEqual(entries, kit.sources())
        self.assertIn(b"refs/remotes/origin/main", entries["git-refs"])
        self.assertEqual(
            set(kit.git("bundle", "list-heads", str(bundle)).splitlines()),
            set(entries["git-refs"].splitlines()),
        )
        subprocess.run(
            ["git", "clone", bundle, r.DATA / "restored"],
            capture_output=True,
            check=True,
        )
        self.assertEqual(
            (r.DATA / "restored/docs/recovery.md").read_bytes(), entries["recovery.md"]
        )
        self.assertEqual(
            subprocess.check_output(["git", "-C", r.DATA / "restored", "rev-parse", tag]),
            kit.git("rev-parse", tag),
        )
        path.write_bytes(data[:-1])
        with self.assertRaises(r.Problem):
            kit.check_kit()

    def test_verification_mismatch(self):
        with (
            patch.object(kit, "crypt", side_effect=[b"ciphertext", b"changed"]),
            self.assertRaises(r.Problem),
        ):
            self.save()
        self.assertFalse(kit.INDEX.exists())
        self.assertEqual(list(r.DATA.glob("*.gpg")), [])

    def test_stale_credentials(self):
        self.save()
        r.publish(r.SOURCE_PASSWORD, b"f" * 64, replace=True)
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()

    def test_push_to_local_remote(self):
        remote = r.DATA / "remote.git"
        self.git("init", "--bare", "-b", "main", str(remote))
        self.git("remote", "add", "origin", str(remote))
        self.git("push", "origin", "main")
        self.git("commit", "--allow-empty", "-m", "recovery update")
        path = self.save()
        index = kit.INDEX.read_bytes()
        refs = kit.git("show-ref", "--head")
        self.git("push", "origin", "main")
        self.assertNotEqual(kit.git("show-ref", "--head"), refs)
        self.assertEqual(kit.check_kit(), path)
        self.assertEqual(kit.INDEX.read_bytes(), index)
        with patch.object(r, "sync") as sync, patch.object(kit, "crypt") as crypt:
            kit.scheduled()
            sync.assert_called_once()
            crypt.assert_not_called()
        self.git("tag", "new-release")
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()
        self.git("tag", "-d", "new-release")
        self.git("commit", "--allow-empty", "-m", "new local commit")
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()

    def test_first_push_and_remote_only_history(self):
        path = self.save()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(kit.check_kit(), path)
        self.git("branch", "new-local-branch")
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()
        self.git("branch", "-d", "new-local-branch")
        other = kit.git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "remote work")
        self.git("update-ref", "refs/remotes/origin/main", other.decode().strip())
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()

    def test_changed_refs_during_bundle_creation(self):
        files = kit.sources()
        self.git("branch", "other")
        with self.assertRaisesRegex(r.Problem, "changed during bundle creation"):
            kit.pack(files)

    def test_legacy_index(self):
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        path = self.save()
        record = json.loads(kit.INDEX.read_bytes())
        record["inputs"] = r.sha(kit.manifest(kit.sources()))
        r.publish(kit.INDEX, json.dumps(record).encode(), replace=True)
        self.assertEqual(kit.check_kit(), path)
        r.publish(r.PASSWORD, b"f" * 64, replace=True)
        with self.assertRaisesRegex(r.Problem, "changed"):
            kit.check_kit()

    def test_dirty_git(self):
        self.save()
        (r.PROJECT / "requirements.txt").write_bytes(b"change")
        with self.assertRaisesRegex(r.Problem, "checkout changed"):
            kit.check_kit()

    def test_reject_unsafe_inputs(self):
        r.PASSWORD.chmod(0o644)
        with self.assertRaises(r.Problem):
            kit.sources()
        r.PASSWORD.chmod(0o600)
        r.publish(r.REMOTE_ID, b"0" * 64, replace=True)
        with self.assertRaises(r.Problem):
            kit.sources()

    def test_source_is_read_only(self):
        for cmd in ("backup", "init", "forget", "prune", "unlock"):
            with self.assertRaises(r.Problem):
                r.remote(cmd)

    def test_stale_kit_does_not_block_sync(self):
        with (
            patch.object(r, "sync") as sync,
            patch.object(kit, "check_kit", side_effect=r.Problem("stale")),
            patch.object(kit.subprocess, "run") as notify,
        ):
            kit.INDEX.touch()
            with self.assertRaisesRegex(r.Problem, "stale"):
                kit.scheduled()
            sync.assert_called_once()
            notify.assert_called_once()


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
