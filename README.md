# sysctlaudit

A sysctl hardening baseline is easy to paste and hard to keep. Values get appended in
one file, overridden in another, and a container runtime flips `ip_forward` back on
after boot. Reading `sysctl.conf` by eye tells you what somebody intended, not what a
host will end up with.

`sysctlaudit` reads sysctl files, or a saved `sysctl -a` dump, applies them in load
order, and reports the keys that are wrong, missing, or assigned twice. It is static:
it never writes a kernel setting and needs no root.

## Install and run

```console
$ pip install .
$ sysctlaudit /etc/sysctl.d/99-hardening.conf --allow-missing
reviewed: /etc/sysctl.d/99-hardening.conf
3 finding(s): 0 high, 2 medium, 1 low
  kernel.kptr_restrict = 0
    medium: should be >= 1, found 0
    why: Unrestricted kernel pointers in /proc make it much easier to build a working
         exploit for a known bug.
  kernel.yama.ptrace_scope = 0
    medium: should be >= 1, found 0
    why: With scope 0 any process of the same user can attach to another and read its
         memory, including a token held by a running agent.
  net.ipv4.ip_forward = 1
    low: should be 0, found 1
    why: A host that forwards packets is a router; on a plain server this is often
         left on by a container runtime and widens what a compromised container can
         reach.
```

Files are applied in the order you list them, and the last assignment wins, which is
how `sysctl --system` resolves `/etc/sysctl.d/*.conf` and `/etc/sysctl.conf`:

```console
$ sysctlaudit /etc/sysctl.d/10-base.conf /etc/sysctl.d/99-local.conf
```

Without `--allow-missing`, every rule whose key is not in the files is reported too,
which is what you want when the file is supposed to be the whole baseline. With it,
only wrong values are shown. `--profile network` and `--profile kernel` narrow the
rule set, `--min-severity medium` hides the low findings, `--strict` exits 1 when
anything is reported, and `--json` prints the same result for a CI comment.

A saved live state can be reviewed the same way:

```console
$ sysctl -a > /tmp/live.txt
$ sysctlaudit /tmp/live.txt --allow-missing
```

## Rules

23 rules, each with the value it wants and the reason.

| Key | Wants | Severity |
| --- | --- | --- |
| `kernel.randomize_va_space` | 2 | high |
| `kernel.kptr_restrict` | >= 1 | medium |
| `kernel.yama.ptrace_scope` | >= 1 | medium |
| `kernel.unprivileged_bpf_disabled` | >= 1 | medium |
| `net.ipv4.conf.all.accept_redirects` | 0 | medium |
| `net.ipv4.conf.default.accept_redirects` | 0 | medium |
| `net.ipv4.conf.all.accept_source_route` | 0 | medium |
| `net.ipv4.conf.all.rp_filter` | 1 | medium |
| `net.ipv4.tcp_syncookies` | 1 | medium |
| `net.ipv6.conf.all.accept_redirects` | 0 | medium |
| `fs.protected_hardlinks` | 1 | medium |
| `fs.protected_symlinks` | 1 | medium |
| `net.ipv4.ip_forward` | 0 | low |
| `net.ipv4.conf.all.log_martians` | 1 | low |
| `net.ipv4.icmp_echo_ignore_broadcasts` | 1 | low |
| `net.ipv4.conf.all.secure_redirects` | 0 | low |
| `net.ipv6.conf.all.accept_ra` | 0 | low |
| `kernel.dmesg_restrict` | 1 | low |
| `kernel.perf_event_paranoid` | >= 2 | low |
| `kernel.core_pattern` | not a pipe to a writable path | low |
| `kernel.sysrq` | 0 | low |
| `fs.suid_dumpable` | 0 | low |
| `vm.swappiness` | <= 10 | low |

### The two rules people argue about

`net.ipv4.ip_forward` is low severity on purpose. A router, a VPN endpoint and a
Kubernetes node all need it, and a rule that shouts about it on every host gets muted.
The finding is a prompt to confirm the host is meant to route.

`kernel.core_pattern` is only reported when the pipe target is a relative path or sits
under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or `/run/user`. Ubuntu's stock
`|/usr/lib/systemd/systemd-coredump` is quiet, because flagging a distribution default
would train people to ignore the tool.

## What else it tells you

- `assigned more than once (last one wins)` lists keys set in more than one place in
  the reviewed files, with both line numbers. This is the usual cause of a value
  reverting after a reboot.
- `keys with no rule` lists settings the files contain that no rule covers, so a reader
  can see the tool did not silently ignore a line. It is not a problem report.
- Lines that are neither `key = value` nor `key: value` are collected and ignored
  rather than guessed at.

## Limits

- Static review only. It does not read the live kernel, so it cannot tell you that a
  container runtime changed `ip_forward` after your file was applied.
- No `/proc/sys` per-interface keys (`net.ipv4.conf.eth0.*`). The `all` and `default`
  keys are the ones a baseline should set; a per-interface override needs its own
  review.
- The rule set is a baseline, not a compliance profile. It does not attempt CIS or
  STIG coverage, and passing it does not make a host compliant.
- Values are compared as integers or as exact strings, so `vm.swappiness = 010` is
  read as 10, not as octal.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT.
