"""Check that cleanup can only select one verified delivery."""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.deployment import localmail


class LocalMail(unittest.TestCase):
    row = b"a" * 32 + b"\t42\n"

    def setUp(self):
        self.submit = self.enterContext(patch.object(localmail, "submit"))
        self.doveadm = self.enterContext(patch.object(localmail, "doveadm"))
        self.enterContext(patch.object(localmail.time, "sleep"))
        self.searches = [b"", self.row, self.row, b""]
        self.signature = "v=1; d=r14s.ch; s=mail; b=test"
        self.mutate = lambda msg: None
        self.doveadm.side_effect = self.mailbox

    def mailbox(self, action, *args):
        if action == "search":
            return self.searches.pop(0)
        if action == "fetch":
            msg = copy.deepcopy(self.submit.call_args.args[0])
            if self.signature:
                msg["DKIM-Signature"] = self.signature
            self.mutate(msg)
            return b"hdr:\n" + msg.as_bytes()
        self.assertEqual(action, "expunge")
        return b""

    def deletions(self):
        return [c for c in self.doveadm.call_args_list if c.args[0] == "expunge"]

    def test_delayed_delivery(self):
        self.searches.insert(1, b"")
        localmail.verify_local()
        self.submit.assert_called_once()
        msg = self.submit.call_args.args[0]
        self.assertEqual(msg["From"], "balasr@r14s.ch")
        self.assertEqual(msg["To"], "bluew@r14s.ch")
        self.assertRegex(str(msg["Message-ID"]), r"^<deploy-[0-9a-f]{32}@r14s\.ch>$")
        self.assertRegex(str(msg["X-R14s-Probe"]), r"^[0-9a-f]{32}$")
        query = (
            "mailbox",
            "INBOX",
            "header",
            "Message-ID",
            str(msg["Message-ID"]),
            "header",
            "X-R14s-Probe",
            str(msg["X-R14s-Probe"]),
        )
        selector = (*query, "mailbox-guid", "a" * 32, "uid", "42")
        self.assertEqual(
            self.doveadm.call_args_list,
            [
                call("search", *query),
                call("search", *query),
                call("search", *query),
                call("fetch", "hdr", *selector),
                call("search", *query),
                call("expunge", *selector),
                call("search", *query),
            ],
        )

    def test_collision(self):
        self.searches = [self.row]
        with self.assertRaisesRegex(RuntimeError, "already exist"):
            localmail.verify_local()
        self.submit.assert_not_called()
        self.assertFalse(self.deletions())

    def test_ambiguous_or_invalid_row(self):
        for row in (self.row * 2, b"bad", b"f" * 32 + b" 4294967296"):
            self.searches = [b"", row]
            with self.subTest(row=row), self.assertRaisesRegex(
                RuntimeError, "Ambiguous"
            ):
                localmail.verify_local()
            self.assertFalse(self.deletions())

    def test_same_subject_wrong_or_duplicate_headers(self):
        for key in ("From", "To", "Message-ID", "X-R14s-Probe", "Auto-Submitted"):

            def remove(msg):
                del msg[key]

            self.mutate = remove
            self.searches = [b"", self.row]
            with self.subTest(key=key), self.assertRaisesRegex(
                RuntimeError, "Unexpected"
            ):
                localmail.verify_local()
            self.assertFalse(self.deletions())
        self.mutate = lambda msg: msg.add_header("X-R14s-Probe", "extra")
        self.searches = [b"", self.row]
        with self.assertRaisesRegex(RuntimeError, "Unexpected"):
            localmail.verify_local()
        self.assertFalse(self.deletions())

    def test_disappeared_or_changed_before_deletion(self):
        for row in (b"", self.row.replace(b"42", b"43"), self.row * 2):
            self.searches = [b"", self.row, row]
            with self.subTest(row=row), self.assertRaisesRegex(RuntimeError, "changed"):
                localmail.verify_local()
            self.assertFalse(self.deletions())

    def test_timeout(self):
        self.searches = [b"", b""]
        with patch.object(
            localmail.time, "monotonic", side_effect=[0, 91]
        ), self.assertRaisesRegex(RuntimeError, "timed out"):
            localmail.verify_local()
        self.submit.assert_called_once()
        self.assertFalse(self.deletions())

    def test_wrong_signer_fails_after_cleanup(self):
        self.signature = "v=1; d=other.r14s.ch; s=mail; b=test"
        with self.assertRaisesRegex(RuntimeError, "expected DKIM"):
            localmail.verify_local()
        self.assertEqual(len(self.deletions()), 1)
        self.assertFalse(self.searches)

    def test_no_second_deletion_after_failed_cleanup(self):
        self.searches[-1] = self.row
        with self.assertRaisesRegex(RuntimeError, "confirm test cleanup"):
            localmail.verify_local()
        self.assertEqual(len(self.deletions()), 1)


if __name__ == "__main__":
    unittest.main()
