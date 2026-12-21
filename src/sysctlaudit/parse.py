"""Parse sysctl settings from files and from `sysctl -a` output."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class SysctlError(ValueError):
    """The input could not be read."""


@dataclass(frozen=True)
class Setting:
    key: str
    value: str
    source: str
    line: int

    @property
    def as_bool(self) -> bool | None:
        lowered = self.value.strip().lower()
        if lowered in {"1", "yes", "on", "true"}:
            return True
        if lowered in {"0", "no", "off", "false"}:
            return False
        return None

    @property
    def as_int(self) -> int | None:
        try:
            return int(self.value.strip())
        except (TypeError, ValueError):
            return None


@dataclass(frozen=True)
class Config:
    settings: tuple[Setting, ...]
    unparsed: tuple[int, ...]

    def effective(self) -> dict[str, Setting]:
        """Later assignments win, which is how `sysctl -p` behaves for one file."""
        result: dict[str, Setting] = {}
        for setting in self.settings:
            result[setting.key] = setting
        return result


def _clean_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_text(text: str, source: str = "<memory>") -> Config:
    settings: list[Setting] = []
    unparsed: list[int] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
        elif ":" in line:
            # `key: value` listings, as printed by some sysctl wrappers.
            key, _, value = line.partition(":")
        else:
            unparsed.append(number)
            continue
        key = key.strip()
        if not key or any(char.isspace() for char in key):
            unparsed.append(number)
            continue
        settings.append(
            Setting(key=key, value=_clean_value(value), source=source, line=number)
        )
    return Config(settings=tuple(settings), unparsed=tuple(unparsed))


def parse_file(path: Path) -> Config:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise SysctlError(f"{path} is not UTF-8 text: {exc.reason}") from exc
    except OSError as exc:
        raise SysctlError(f"cannot read {path}: {exc.strerror or exc}") from exc
    return parse_text(text, str(path))


def merge(configs: list[Config]) -> Config:
    """Apply files in the order the kernel reads them: last write wins."""
    settings: list[Setting] = []
    unparsed: list[int] = []
    for config in configs:
        settings.extend(config.settings)
        unparsed.extend(config.unparsed)
    return Config(settings=tuple(settings), unparsed=tuple(unparsed))
