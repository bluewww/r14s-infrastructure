from collections.abc import Mapping

class ConfigObj:
    def __init__(
        self, infile: str, *, interpolation: bool, file_error: bool
    ) -> None: ...
    def __getitem__(self, section: str) -> Mapping[str, object] | str | list[str]: ...
