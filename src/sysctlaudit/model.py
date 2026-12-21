"""Rule model shared by the network and kernel rule sets."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable

from .parse import Setting


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}[self.value]


# A check receives the setting when it is present and returns None when the value
# is acceptable, or a short reason when it is not.
Check = Callable[[Setting], "str | None"]


@dataclass(frozen=True)
class Rule:
    key: str
    severity: Severity
    expected: str
    why: str
    check: Check

    def evaluate(self, settings: dict[str, Setting]) -> "Result | None":
        setting = settings.get(self.key)
        if setting is None:
            return Result(self, None, "not set in the reviewed files")
        reason = self.check(setting)
        if reason is None:
            return None
        return Result(self, setting, reason)


@dataclass(frozen=True)
class Result:
    rule: Rule
    setting: Setting | None
    reason: str

    @property
    def missing(self) -> bool:
        return self.setting is None

    @property
    def value(self) -> str:
        return self.setting.value if self.setting else "-"

    def format(self, path: str) -> str:
        where = f"{path}:{self.setting.line}" if self.setting else f"{path}: (absent)"
        return f"{where}: {self.rule.severity.value}: {self.rule.key} = {self.value} ({self.reason})"


def is_zero(setting: Setting) -> str | None:
    value = setting.as_int
    if value == 0:
        return None
    return f"should be 0, found {setting.value or 'empty'}"


def is_one(setting: Setting) -> str | None:
    value = setting.as_int
    if value == 1:
        return None
    return f"should be 1, found {setting.value or 'empty'}"


def at_least(threshold: int) -> Check:
    def check(setting: Setting) -> str | None:
        value = setting.as_int
        if value is not None and value >= threshold:
            return None
        return f"should be >= {threshold}, found {setting.value or 'empty'}"

    return check


def at_most(threshold: int) -> Check:
    def check(setting: Setting) -> str | None:
        value = setting.as_int
        if value is not None and value <= threshold:
            return None
        return f"should be <= {threshold}, found {setting.value or 'empty'}"

    return check


def one_of(*allowed: str) -> Check:
    accepted = {item.lower() for item in allowed}

    def check(setting: Setting) -> str | None:
        if setting.value.strip().lower() in accepted:
            return None
        return f"should be one of {', '.join(allowed)}, found {setting.value or 'empty'}"

    return check
