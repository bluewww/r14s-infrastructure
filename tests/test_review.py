"""Exercise the daily checks against the recovery files without root."""

import io
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import catalog

worker = runpy.run_path(str(catalog.FILES / catalog.WORKER[1:]))
scope = worker["matches"].__globals__


class Review(unittest.TestCase):
    def test_invalid_renewal_section(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "cli.ini").touch()
        hooks = root / "renewal-hooks/deploy"
        hooks.mkdir(parents=True)
        for name in ("r14s-mail", "r14s-mta-sts"):
            (hooks / name).touch(mode=0o700)
        configobj = Mock()
        configobj.ConfigObj.return_value = {"renewalparams": "invalid"}
        with (
            patch.dict(sys.modules, configobj=configobj),
            patch.dict(scope, Path=lambda path: root, safe_file=lambda path: True),
        ):
            self.assertFalse(worker["renewal"]())

    def test_jail_status(self):
        for status in (
            "Currently banned: 0",
            "Banned IP list:",
            "Currently banned: 1\nBanned IP list:",
        ):
            with (
                self.subTest(status=status),
                patch.dict(scope, output=Mock(return_value=status)),
                self.assertRaises(ValueError),
            ):
                worker["jail_status"]("sshd")
        for addresses in ([], ["192.0.2.1", "2001:db8::1"]):
            status = f"Currently banned: {len(addresses)}\nBanned IP list: {' '.join(addresses)}"
            with patch.dict(scope, output=Mock(return_value=status)):
                self.assertEqual(
                    list(map(str, worker["jail_status"]("sshd"))), addresses
                )

    def test_incomplete_review_retries_without_logging_details(self):
        report = {"critical": []}
        with (
            patch.dict(
                scope,
                drift=Mock(side_effect=PermissionError("private path")),
                storage=Mock(),
                certificate_checks=Mock(),
                bans=Mock(side_effect=[ValueError("private IP"), ([], 3)]),
                BOOT=Mock(read_text=Mock(return_value="boot")),
            ),
            patch("time.sleep"),
            redirect_stdout(io.StringIO()) as log,
        ):
            worker["review"](report)
        self.assertEqual(
            report["critical"], [["Configuration", "Check did not complete."]]
        )
        self.assertEqual(report["bans_checked"], 3)
        self.assertNotIn("private", log.getvalue())

    def test_postfix_daemons(self):
        events = runpy.run_path(str(catalog.FILES / "usr/local/lib/r14s-health.py"))["events"]
        for name in ("master", "qmgr", "smtp", "smtpd"):
            for reason in ("fatal", "panic"):
                line = f"host postfix/{name}[432]: {reason}: service failed"
                self.assertEqual(list(events(line)), ["postfix_fatal"])
        self.assertEqual(list(events("host postfix/master[42]: daemon started")), [])

    def test_zone(self):
        original = (catalog.FILES / worker["ZONE"][1:]).read_bytes()
        equivalent = worker["equivalent_zone"]
        self.assertTrue(equivalent(original))
        self.assertTrue(equivalent(original.replace(b"Public", b"Custom title")))
        for extra in (
            b"<forward/>",
            b'<service name="ssh"/>',
            b"<rule/>",
            b'<service name="http"><port/></service>',
            b"invalid",
        ):
            self.assertFalse(
                equivalent(original.replace(b"</zone>", extra + b"</zone>"))
            )
        self.assertFalse(equivalent(original.replace(b"ssh", b"other")))

    def test_manifest(self):
        entries, private = catalog.reviewed()
        manifest = catalog.FILES / catalog.BASE[1:]
        # Map production paths to the staging tree and simulate root ownership.
        with patch.dict(
            scope, MANIFEST=manifest, safe_file=lambda p: True
        ), patch.object(Path, "stat", autospec=True) as mocked:
            real = os.stat

            def metadata(p, **kw):
                s = list(
                    real(
                        (
                            catalog.FILES / catalog.WORKER[1:]
                            if str(p) == catalog.WORKER
                            else p
                        ),
                        **kw
                    )
                )
                s[0] = stat.S_IFREG | 0o644
                s[4:6] = [0, 0]
                return os.stat_result(s)

            mocked.side_effect = metadata
            scope["load_pins"]()
            pins = scope["PINS"]
            self.assertEqual(
                set(pins) - {str(manifest)},
                (set(entries) - {catalog.BASE}) | set(private),
            )
            self.assertEqual(scope["MODES"][catalog.WORKER], 0o644)
            with patch.object(
                Path, "read_bytes", return_value=b"{}"
            ), self.assertRaises(ValueError):
                scope["load_pins"]()
            path = Path(catalog.WORKER)
            data = (catalog.FILES / catalog.WORKER[1:]).read_bytes()
            with patch.object(Path, "read_bytes", return_value=data):
                self.assertTrue(scope["matches"](path, pins[str(path)]))
                with patch.dict(scope["MODES"], {str(path): 0o600}):
                    self.assertFalse(scope["matches"](path, pins[str(path)]))
            with patch.object(Path, "read_bytes", return_value=data + b"# drift"):
                self.assertFalse(scope["matches"](path, pins[str(path)]))

    def test_hooks(self):
        for name, host, services in (
            ("r14s-mail", "mail.r14s.ch", ["postfix", "dovecot"]),
            ("r14s-mta-sts", "mta-sts.r14s.ch", ["nginx"]),
        ):
            code = (
                catalog.FILES / "etc/letsencrypt/renewal-hooks/deploy" / name
            ).read_text()
            for command in (
                "/usr/sbin/nginx",
                "/usr/sbin/postconf",
                "/usr/bin/doveconf",
            ):
                code = code.replace(command, "true")
            code = code.replace("/usr/bin/systemctl", "echo")
            for domain in (
                "mail.r14s.ch",
                "mta-sts.r14s.ch",
                "r14s.ch",
                "mail.r14s.ch.extra",
            ):
                env = {"RENEWED_LINEAGE": "/etc/letsencrypt/live/" + domain}
                got = subprocess.check_output(
                    ["/bin/sh", "-c", code], text=True, env=env
                )
                want = ["reload " + s for s in services] if domain == host else []
                self.assertEqual(got.splitlines(), want)


if __name__ == "__main__":
    unittest.main()
