"""Read the reviewed reporting release without changing the on-host receipt."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal

from tools.controller import transaction

DEFINITION = "releases/reporting.json"
HELPERS = ("transaction.py", "live.py", "localmail.py", "aliascheck.py")


@dataclass(frozen=True, slots=True)
class ReportingRelease:
    audited: str
    approved: str
    rollback: str
    receipt_format: Literal[1]
    paths: tuple[str, ...]
    helpers: Mapping[str, str]
    controller_sha256: str


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate release field")
    return values


def parse(raw: bytes) -> ReportingRelease:
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or data.keys() != {
        f.name for f in fields(ReportingRelease)
    }:
        raise ValueError("Unexpected reporting release fields")
    for key in ("audited", "approved", "rollback"):
        if not isinstance(data[key], str) or not re.fullmatch(
            "[0-9a-f]{40}", data[key]
        ):
            raise ValueError(f"Expected full Git commit for {key}")
    if type(data["receipt_format"]) is not int or data["receipt_format"] != 1:
        raise ValueError("Unsupported rollback receipt format")
    if data["paths"] != list(transaction.FILES):
        raise ValueError("Release paths must match the ordered transaction files")
    helpers = data["helpers"]
    if not isinstance(helpers, dict) or helpers.keys() != set(HELPERS):
        raise ValueError("Unexpected reporting helpers")
    for digest in (*helpers.values(), data["controller_sha256"]):
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError(
                "Expected SHA-256 digest for each helper and the controller"
            )
    data["helpers"] = MappingProxyType(helpers)
    data["paths"] = transaction.FILES
    return ReportingRelease(**data)
