from collections.abc import Mapping
from pathlib import Path

MAIL_LOG: Path

def evidence(log: str) -> tuple[bool, dict[str, int]]: ...
def delivered(
    subject: str, submitted: Mapping[str, int], timeout: float
) -> int | None: ...
def verify_client() -> None: ...
