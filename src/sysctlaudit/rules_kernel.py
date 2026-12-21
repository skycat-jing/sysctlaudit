"""Kernel and memory hardening rules."""

from __future__ import annotations

from .model import Rule, Severity, at_least, at_most, is_one, is_zero, one_of
from .parse import Setting


def _not_a_pipe(setting: Setting) -> str | None:
    value = setting.value.strip()
    if not value.startswith("|"):
        return None
    program = value[1:].split()[0] if value[1:].split() else ""
    if not program.startswith("/"):
        return "core_pattern pipes crashes into a relative program path"
    unsafe = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/")
    if program.startswith(unsafe):
        return f"core_pattern pipes crashes into {program}, which a user can write"
    return None


KERNEL_RULES: tuple[Rule, ...] = (
    Rule(
        key="kernel.randomize_va_space",
        severity=Severity.HIGH,
        expected="2",
        why="Full ASLR is the cheapest mitigation against a memory-corruption exploit; "
        "0 disables it entirely.",
        check=one_of("2"),
    ),
    Rule(
        key="kernel.kptr_restrict",
        severity=Severity.MEDIUM,
        expected="1 or 2",
        why="Unrestricted kernel pointers in /proc make it much easier to build a "
        "working exploit for a known bug.",
        check=at_least(1),
    ),
    Rule(
        key="kernel.dmesg_restrict",
        severity=Severity.LOW,
        expected="1",
        why="An unprivileged user reading the kernel ring buffer learns addresses and "
        "driver details that help an exploit.",
        check=is_one,
    ),
    Rule(
        key="kernel.yama.ptrace_scope",
        severity=Severity.MEDIUM,
        expected=">= 1",
        why="With scope 0 any process of the same user can attach to another and read "
        "its memory, including a token held by a running agent.",
        check=at_least(1),
    ),
    Rule(
        key="kernel.core_pattern",
        severity=Severity.LOW,
        expected="not a pipe to a program",
        why="A core_pattern starting with '|' runs a program on every crash; on a "
        "shared host that is an escalation path if the program is writable.",
        check=_not_a_pipe,
    ),
    Rule(
        key="kernel.sysrq",
        severity=Severity.LOW,
        expected="0",
        why="Magic SysRq lets a console user kill processes and dump memory; a server "
        "that never needs it should have it off.",
        check=is_zero,
    ),
    Rule(
        key="kernel.unprivileged_bpf_disabled",
        severity=Severity.MEDIUM,
        expected="1 or 2",
        why="Unprivileged BPF has been the source of several privilege-escalation bugs; "
        "disabling it removes the attack surface for non-root users.",
        check=at_least(1),
    ),
    Rule(
        key="kernel.perf_event_paranoid",
        severity=Severity.LOW,
        expected=">= 2",
        why="Permissive perf events let an unprivileged user sample kernel addresses, "
        "which is the first step of a side-channel attack.",
        check=at_least(2),
    ),
    Rule(
        key="fs.protected_hardlinks",
        severity=Severity.MEDIUM,
        expected="1",
        why="Without this, a user can hardlink to a file they cannot read and trick a "
        "root-owned process into writing to it.",
        check=is_one,
    ),
    Rule(
        key="fs.protected_symlinks",
        severity=Severity.MEDIUM,
        expected="1",
        why="Symlink protection in sticky world-writable directories such as /tmp is "
        "the other half of the same trick.",
        check=is_one,
    ),
    Rule(
        key="fs.suid_dumpable",
        severity=Severity.LOW,
        expected="0",
        why="A setuid program that dumps core writes its memory, secrets included, to "
        "a file an attacker may be able to read.",
        check=is_zero,
    ),
    Rule(
        key="vm.swappiness",
        severity=Severity.LOW,
        expected="<= 10 on servers",
        why="Low swappiness keeps secrets in RAM instead of on a disk that may be "
        "unencrypted; it is a preference, not a hard rule.",
        check=at_most(10),
    ),
)
