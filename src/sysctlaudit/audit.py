"""Run the rule sets against a parsed configuration."""

from __future__ import annotations

from .model import Result, Rule, Severity
from .parse import Config
from .rules_kernel import KERNEL_RULES
from .rules_network import NETWORK_RULES

ALL_RULES: tuple[Rule, ...] = NETWORK_RULES + KERNEL_RULES


def select(profile: str) -> tuple[Rule, ...]:
    if profile == "network":
        return NETWORK_RULES
    if profile == "kernel":
        return KERNEL_RULES
    return ALL_RULES


def audit(config: Config, profile: str = "all") -> list[Result]:
    settings = config.effective()
    results: list[Result] = []
    for rule in select(profile):
        outcome = rule.evaluate(settings)
        if outcome is not None:
            results.append(outcome)
    return sorted(results, key=lambda r: (r.rule.severity.rank, r.rule.key))


def summarise(results: list[Result]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for result in results:
        counts[result.rule.severity.value] += 1
    return counts


def shadowed(config: Config) -> list[tuple[str, list[int]]]:
    """Keys assigned more than once, where only the last assignment takes effect."""
    seen: dict[str, list[int]] = {}
    for setting in config.settings:
        seen.setdefault(setting.key, []).append(setting.line)
    return [(key, lines) for key, lines in sorted(seen.items()) if len(lines) > 1]


def unknown_keys(config: Config) -> list[str]:
    """Settings that look like sysctl keys but no rule mentions.

    Not an error: a hardening review covers a subset. It is reported so a reader
    knows the tool did not silently skip a line it did not understand.
    """
    known = {rule.key for rule in ALL_RULES}
    return sorted({setting.key for setting in config.settings} - known)


__all__ = [
    "ALL_RULES",
    "KERNEL_RULES",
    "NETWORK_RULES",
    "Severity",
    "audit",
    "select",
    "shadowed",
    "summarise",
    "unknown_keys",
]
