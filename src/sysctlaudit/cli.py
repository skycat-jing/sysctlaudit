"""Command-line entry point for sysctlaudit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import audit, shadowed, summarise, unknown_keys
from .model import Severity
from .parse import Config, SysctlError, merge, parse_file

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sysctlaudit",
        description=(
            "Audit sysctl hardening in files or `sysctl -a` output. Static only."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="sysctl.conf style files or saved `sysctl -a` output, in load order",
    )
    parser.add_argument(
        "--profile",
        choices=["all", "network", "kernel"],
        default="all",
        help="rule set to apply (default: all)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="hide findings below this severity (default: low)",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="only report wrong values, not settings that are absent",
    )
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument(
        "--strict", action="store_true", help="exit 1 when any finding is reported"
    )
    return parser


def render_text(paths: list[str], results, counts, duplicates, extras) -> str:
    lines = [f"reviewed: {', '.join(paths)}"]
    if not results:
        lines.append("no findings: every reviewed key holds the expected value")
    else:
        lines.append(
            f"{len(results)} finding(s): {counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low"
        )
        for result in results:
            lines.append(f"  {result.rule.key} = {result.value}")
            lines.append(f"    {result.rule.severity.value}: {result.reason}")
            lines.append(f"    why: {result.rule.why}")
    if duplicates:
        lines.append("")
        lines.append("assigned more than once (last one wins):")
        for key, numbers in duplicates:
            places = ", ".join(f"line {number}" for number in numbers)
            lines.append(f"  {key}  ({places})")
    if extras:
        lines.append("")
        lines.append(f"keys with no rule ({len(extras)}): {', '.join(extras[:8])}"
                     + (" ..." if len(extras) > 8 else ""))
    return "\n".join(lines)


def render_json(paths, results, counts, duplicates, extras) -> str:
    return json.dumps(
        {
            "files": paths,
            "summary": {"total": len(results), **counts},
            "findings": [
                {
                    "key": result.rule.key,
                    "severity": result.rule.severity.value,
                    "expected": result.rule.expected,
                    "value": result.value,
                    "missing": result.missing,
                    "reason": result.reason,
                    "why": result.rule.why,
                }
                for result in results
            ],
            "duplicates": [{"key": key, "lines": list(numbers)} for key, numbers in duplicates],
            "uncovered_keys": extras,
        },
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths:
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    configs: list[Config] = []
    for name in args.paths:
        try:
            configs.append(parse_file(Path(name)))
        except SysctlError as exc:
            print(f"sysctlaudit: {exc}", file=sys.stderr)
            return EXIT_USAGE

    combined = merge(configs)
    minimum = Severity(args.min_severity)
    results = [
        result
        for result in audit(combined, args.profile)
        if result.rule.severity.rank <= minimum.rank
        and not (args.allow_missing and result.missing)
    ]
    counts = summarise(results)
    duplicates = shadowed(combined)
    extras = unknown_keys(combined)

    printer = render_json if args.json else render_text
    print(printer(args.paths, results, counts, duplicates, extras))

    if args.strict and results:
        return EXIT_FINDINGS
    return EXIT_OK
