"""Network stack hardening rules.

Each rule names the value the kernel needs and what breaks without it. The
`why` text is short on purpose: it is the sentence a reviewer repeats in a pull
request comment.
"""

from __future__ import annotations

from .model import Rule, Severity, is_one, is_zero

NETWORK_RULES: tuple[Rule, ...] = (
    Rule(
        key="net.ipv4.ip_forward",
        severity=Severity.LOW,
        expected="0",
        why="A host that forwards packets is a router; on a plain server this is often "
        "left on by a container runtime and widens what a compromised container can reach.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv4.conf.all.accept_redirects",
        severity=Severity.MEDIUM,
        expected="0",
        why="Accepting ICMP redirects lets an on-path attacker rewrite a host's route table.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv4.conf.default.accept_redirects",
        severity=Severity.MEDIUM,
        expected="0",
        why="The default applies to interfaces created later, so a missing default "
        "reopens the hole the 'all' setting closed.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv4.conf.all.accept_source_route",
        severity=Severity.MEDIUM,
        expected="0",
        why="Source routing lets a sender choose the path, which is a spoofing aid and "
        "is never needed on a normal server.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv4.conf.all.rp_filter",
        severity=Severity.MEDIUM,
        expected="1",
        why="Reverse-path filtering drops packets whose source address could not have "
        "arrived on that interface, which stops simple spoofing.",
        check=is_one,
    ),
    Rule(
        key="net.ipv4.conf.all.log_martians",
        severity=Severity.LOW,
        expected="1",
        why="Logging impossible source addresses is the only record you get of a "
        "spoofing attempt that rp_filter already dropped.",
        check=is_one,
    ),
    Rule(
        key="net.ipv4.tcp_syncookies",
        severity=Severity.MEDIUM,
        expected="1",
        why="Without SYN cookies a flood fills the backlog and legitimate connections "
        "are refused.",
        check=is_one,
    ),
    Rule(
        key="net.ipv4.icmp_echo_ignore_broadcasts",
        severity=Severity.LOW,
        expected="1",
        why="Answering broadcast pings makes the host usable as a Smurf amplifier.",
        check=is_one,
    ),
    Rule(
        key="net.ipv6.conf.all.accept_redirects",
        severity=Severity.MEDIUM,
        expected="0",
        why="IPv6 redirects are the same route-table problem as the IPv4 case, and are "
        "often missed because only the IPv4 keys get set.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv6.conf.all.accept_ra",
        severity=Severity.LOW,
        expected="0",
        why="Router advertisements on a server let any host on the link hand it a new "
        "default route.",
        check=is_zero,
    ),
    Rule(
        key="net.ipv4.conf.all.secure_redirects",
        severity=Severity.LOW,
        expected="0",
        why="Secure redirects still accept redirects from any gateway in the default "
        "list, which is broader than most servers need.",
        check=is_zero,
    ),
)
