import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import recover as r


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.full, self.mail, self.guest = (
            base / name for name in ("full", "mail", "guest")
        )
        self.guest.mkdir()
        self.pins = {}
        for name in (*r.reviewed()[1], *r.PRIVATE_FILES):
            root = self.mail if name.endswith(".sieve") else self.full
            self.pins[name] = r.digest(self.put(root, name, "fixture"))
        for name in ("signingtable", "trustedhosts", "r14s.ch/test.key"):
            self.put(self.full, r.DKIM + "/" + name)
        self.table = self.put(
            self.full,
            r.DKIM + "/keytable",
            "test r14s.ch:mail:/etc/postfix/dkim/r14s.ch/test.key",
        )
        for name in ("options-ssl-nginx.conf", "ssl-dhparams.pem"):
            self.put(self.full, r.LE + "/" + name)
        for host in r.NAMES:
            for kind in ("privkey", "fullchain"):
                self.put(self.full, f"{r.LE}/archive/{host}/{kind}1.pem")
                link = self.full / r.LE[1:] / "live" / host / (kind + ".pem")
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(f"../../archive/{host}/{kind}1.pem")
        for site in ("r14s", "r14s-mta-sts"):
            self.put(self.full, f"/var/www/{site}/index.html")
        for name in ("Inbox", "Drafts", "Sent", "Junk", "Trash"):
            folder = r.BOX + "/" + name
            self.put(self.mail, folder + "/dovecot-uidlist")
            for part in ("cur", "new"):
                (self.mail / folder[1:] / part).mkdir()
        self.message = self.put(self.mail, r.BOX + "/Inbox/cur/123:2,S", "latest")
        self.put(self.full, r.BOX + "/Inbox/cur/123:2,S", "old")
        self.put(self.full, r.BOX + "/Inbox/cur/deleted", "stale")
        self.put(self.mail, "/var/mail/bluew", "")
        self.put(self.mail, "/var/lib/dovecot/sieve/default.svbin")
        for name in (
            "/etc/shadow",
            "/etc/network/interfaces",
            "/home/bluew/.ssh/authorized_keys",
        ):
            self.put(self.full, name)

    def put(self, base, name, data="sample"):
        path = base / name[1:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def plan(self):
        plan = r.Plan()
        plan.snapshots(self.full, self.mail, self.pins)
        return plan

    def test_selective_copy_and_rerun(self):
        plan = self.plan()
        self.assertGreater(plan.apply(self.guest), 0)
        self.assertEqual(plan.apply(self.guest), 0)
        target = self.guest / self.message.relative_to(self.mail)
        self.assertEqual(target.read_text(), "latest")
        self.assertEqual(target.stat().st_mtime_ns, self.message.stat().st_mtime_ns)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertTrue((target.parents[1] / "tmp").is_dir())
        for name in (
            "etc/shadow",
            "etc/network/interfaces",
            "home/bluew/.ssh",
            "etc/letsencrypt/accounts",
        ):
            self.assertFalse((self.guest / name).exists())
        self.assertFalse(target.with_name("deleted").exists())
        target.write_text("new arrival")
        with self.assertRaises(ValueError):
            plan.apply(self.guest)
        self.assertEqual(target.read_text(), "new arrival")

    def test_partial_mail_is_not_merged(self):
        self.put(self.guest, r.BOX + "/Inbox/cur/other")
        with self.assertRaises(ValueError):
            self.plan().apply(self.guest)
        self.assertFalse((self.guest / "etc").exists())

    def test_missing_folder_and_uidlist(self):
        uid = self.mail / r.BOX[1:] / "Sent/dovecot-uidlist"
        uid.unlink()
        with self.assertRaises(ValueError):
            self.plan()
        uid.write_text("restored")
        uid.with_name("new").rmdir()
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_map(self):
        self.put(self.full, "/etc/postfix/virtual", "unexpected")
        with self.assertRaises(ValueError):
            self.plan()

    def test_dkim_traversal(self):
        self.table.write_text(
            "key r14s.ch:mail:/etc/postfix/dkim/r14s.ch/../../../shadow"
        )
        with self.assertRaises(ValueError):
            self.plan()

    def test_destination_link(self):
        (self.guest / "etc").symlink_to(self.full / "etc")
        with self.assertRaises(ValueError):
            self.plan().apply(self.guest)

    def test_mail_link(self):
        self.message.with_name("bad").symlink_to(self.full / "etc/shadow")
        with self.assertRaises(ValueError):
            self.plan()

    def test_unknown_filter_and_compiled_state(self):
        plan = self.plan()
        self.assertNotIn("/var/lib/dovecot/sieve/default.svbin", plan.entries)
        self.put(self.mail, "/var/lib/dovecot/sieve/default.sieve", "changed")
        with self.assertRaises(ValueError):
            self.plan()

    def test_sieve_repair_and_idempotence(self):
        source = self.put(self.guest, r.SIEVE)
        binary = source.with_suffix(".svbin")

        def compile_sieve(tool, src, dest):
            self.assertEqual((tool, src, dest), ("sievec", str(source), str(binary)))
            binary.write_bytes(b"compiled")
            binary.chmod(0o600)

        with (
            patch.object(r, "ROOT", self.guest),
            patch.object(r, "command", side_effect=compile_sieve) as compiler,
        ):
            owner = (os.getuid(), os.getgid())
            self.assertTrue(r.compile_sieve(*owner))
            self.assertEqual(binary.stat().st_mode & 0o7777, 0o640)
            binary.chmod(0o600)
            self.assertTrue(r.compile_sieve(*owner))
            self.assertEqual(binary.stat().st_mode & 0o7777, 0o640)
            self.assertFalse(r.compile_sieve(*owner))
            compiler.assert_called_once()
            binary.unlink()
            binary.symlink_to(source)
            with self.assertRaises(ValueError):
                r.compile_sieve(*owner)

    def test_wrong_certificate(self):
        link = self.full / r.LE[1:] / "live" / r.NAMES[0] / "privkey.pem"
        link.unlink()
        link.symlink_to("../../archive/r14s.ch/privkey1.pem")
        with self.assertRaises(ValueError):
            self.plan()

    def test_unexpected_spool(self):
        self.put(self.mail, "/var/mail/bluew", "unprocessed")
        with self.assertRaises(ValueError):
            self.plan()

    def test_production_is_not_a_preview_target(self):
        with self.assertRaises(ValueError):
            r.Plan().pending(Path("/"))
        with self.assertRaises(ValueError):
            r.path_at(self.guest, "/etc/../root")

    def test_public_catalog(self):
        public = r.Plan()
        public.public()
        self.assertEqual(len(public.entries), 64)
        self.assertEqual(public.apply(self.guest), 64)
        self.assertEqual(public.apply(self.guest), 0)
        self.assertEqual(
            (self.guest / "usr/local/sbin/r14s-backup").stat().st_mode & 0o777, 0o700
        )
        self.assertFalse((self.guest / "etc/postfix/virtual").exists())
        for name, entry in public.entries.items():
            if name.endswith((".py", "/r14s-backup")):
                assert entry.source is not None
                ast.parse(entry.source.read_bytes(), feature_version=(3, 11))
        zone = ElementTree.parse(
            self.guest / "etc/firewalld/zones/public.xml"
        ).getroot()
        self.assertEqual({p.tag for p in zone}, {"service", "short"})
        self.assertEqual(
            {s.attrib["name"] for s in zone.findall("service")},
            {
                "ssh",
                "smtp",
                "smtps",
                "smtp-submission",
                "imap",
                "imaps",
                "http",
                "https",
                "dhcpv6-client",
            },
        )


if __name__ == "__main__":
    unittest.main()
