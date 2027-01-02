"""Check the public interface rule without importing the candidate module."""

import ast
import sys
import unittest
from pathlib import Path
from textwrap import dedent

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.check_annotations import missing, signatures


class Annotations(unittest.TestCase):
    def test_public_signatures(self) -> None:
        source = """
            async def send(message, /, retries: int, *args, timeout, **options):
                pass

            class Client:
                def __init__(self, address):
                    pass

                @classmethod
                def connect(cls, address: str):
                    pass

                @staticmethod
                def encode(self) -> bytes:
                    pass
        """
        self.assertEqual(
            [(name, arg) for _, name, arg in missing(ast.parse(dedent(source)))],
            [
                ("send", "message"),
                ("send", "timeout"),
                ("send", "*args"),
                ("send", "**options"),
                ("send", "return"),
                ("Client.__init__", "address"),
                ("Client.__init__", "return"),
                ("Client.connect", "return"),
                ("Client.encode", "self"),
            ],
        )

    def test_stub_matches_calling_convention(self) -> None:
        def method(declaration: str) -> ast.Module:
            return ast.parse("class Client:\n    " + declaration + ": ...")

        stub = signatures(
            method("def send(self, msg: str, /, *, retries: int = ...) -> None")
        )
        self.assertEqual(
            stub, signatures(method("def send(self, msg, /, *, retries=2)"))
        )
        for declaration in (
            "def send(self, msg, *, retries=2)",
            "def send(self, msg, /, retries=2)",
            "def send(self, msg, /, *, retries)",
            "def send(self, msg, /, *, count=2)",
            "async def send(self, msg, /, *, retries=2)",
            "@staticmethod\n    def send(self, msg, /, *, retries=2)",
        ):
            with self.subTest(declaration=declaration):
                self.assertNotEqual(stub, signatures(method(declaration)))

    def test_only_public_callables(self) -> None:
        source = """
            def _helper(x):
                pass
            class _Internal:
                def run(self, x):
                    pass
            class Client:
                @classmethod
                def connect(cls, address: str) -> None:
                    def callback(value):
                        pass
                def send(self, /, *args: str, timeout: int, **kw: str) -> None:
                    pass
        """
        self.assertEqual(list(missing(ast.parse(dedent(source)))), [])


if __name__ == "__main__":
    unittest.main()
