import unittest

from sysctlaudit.audit import ALL_RULES, KERNEL_RULES, NETWORK_RULES, audit, select
from sysctlaudit.parse import parse_text


def audit_text(text, profile="all"):
    return audit(parse_text(text), profile)


HARDENED = """
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv4.conf.all.secure_redirects = 0
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.core_pattern = core
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
vm.swappiness = 10
"""


class HardenedTests(unittest.TestCase):
    def test_fully_hardened_file_has_no_findings(self):
        self.assertEqual(audit_text(HARDENED), [])

    def test_every_rule_has_why_and_expected(self):
        for rule in ALL_RULES:
            self.assertTrue(rule.why, rule.key)
            self.assertTrue(rule.expected, rule.key)

    def test_rule_keys_are_unique(self):
        keys = [rule.key for rule in ALL_RULES]
        self.assertEqual(len(keys), len(set(keys)))


class FindingTests(unittest.TestCase):
    def test_absent_setting_is_reported(self):
        results = audit_text("kernel.sysrq = 0\n", profile="kernel")
        missing = [r for r in results if r.missing]
        self.assertTrue(missing)
        self.assertEqual(missing[0].value, "-")

    def test_wrong_value_is_reported_with_found_value(self):
        results = audit_text("kernel.randomize_va_space = 0\n", profile="kernel")
        self.assertEqual(results[0].rule.key, "kernel.randomize_va_space")
        self.assertEqual(results[0].value, "0")
        self.assertIn("found 0", results[0].reason)

    def test_empty_value_is_reported(self):
        results = audit_text("kernel.randomize_va_space =\n", profile="kernel")
        self.assertIn("empty", results[0].reason)

    def test_boolean_word_accepted_where_int_expected(self):
        self.assertEqual(audit_text("fs.protected_hardlinks = 1\n", profile="kernel")[0].rule.key,
                         "kernel.randomize_va_space")

    def test_high_severity_sorts_first(self):
        text = "net.ipv4.ip_forward = 1\nkernel.randomize_va_space = 0\n"
        results = audit_text(text)
        self.assertEqual(results[0].rule.key, "kernel.randomize_va_space")
        self.assertEqual(results[0].rule.severity.value, "high")

    def test_core_pattern_pipe_to_trusted_path_is_quiet(self):
        text = "kernel.core_pattern = |/usr/lib/systemd/systemd-coredump %P %u\n"
        keys = [r.rule.key for r in audit_text(text, profile="kernel")]
        self.assertNotIn("kernel.core_pattern", keys)

    def test_core_pattern_pipe_to_writable_path_is_reported(self):
        text = "kernel.core_pattern = |/tmp/coredump\n"
        keys = [r.rule.key for r in audit_text(text, profile="kernel")]
        self.assertIn("kernel.core_pattern", keys)

    def test_core_pattern_relative_pipe_is_reported(self):
        text = "kernel.core_pattern = |coredump\n"
        keys = [r.rule.key for r in audit_text(text, profile="kernel")]
        self.assertIn("kernel.core_pattern", keys)

    def test_core_pattern_plain_value_is_quiet(self):
        results = audit_text("kernel.core_pattern = core\n", profile="kernel")
        self.assertNotIn("kernel.core_pattern", [r.rule.key for r in results])

    def test_ptrace_scope_above_minimum_is_quiet(self):
        results = audit_text("kernel.yama.ptrace_scope = 3\n", profile="kernel")
        self.assertNotIn("kernel.yama.ptrace_scope", [r.rule.key for r in results])

    def test_vm_swappiness_above_threshold(self):
        results = audit_text("vm.swappiness = 60\n", profile="kernel")
        self.assertIn("vm.swappiness", [r.rule.key for r in results])


class ProfileTests(unittest.TestCase):
    def test_network_profile_only_network_rules(self):
        self.assertTrue(all(rule in NETWORK_RULES for rule in select("network")))

    def test_kernel_profile_only_kernel_rules(self):
        self.assertTrue(all(rule in KERNEL_RULES for rule in select("kernel")))

    def test_all_profile_is_both(self):
        self.assertEqual(len(select("all")), len(NETWORK_RULES) + len(KERNEL_RULES))

    def test_profile_filters_findings(self):
        text = "net.ipv4.ip_forward = 1\nkernel.randomize_va_space = 0\n"
        keys = [r.rule.key for r in audit_text(text, profile="network") if not r.missing]
        self.assertEqual(keys, ["net.ipv4.ip_forward"])


if __name__ == "__main__":
    unittest.main()
